import React from "react";
import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  CircleAlert,
  Gift,
  Info,
  Loader2,
  Plus,
  RefreshCw,
  Settings2,
  Sparkles,
  User,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { toast } from "@/lib/toast";
import { authApi } from "@/lib/api";
import { subscriptionApi } from "@/lib/api/subscription";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ManagedAccountRemoveDialog,
  type ManagedAccountRemoveTarget,
} from "./ManagedAccountRemoveDialog";
import { useManagedAccountUsers } from "./hooks/useManagedAccountUsers";
import {
  ManagedAccountsGroup,
  type GroupAccountRow,
} from "@/components/settings/auth/ManagedAccountsGroup";
import { signedInDate } from "@/components/settings/auth/accountDetails";
import { WorkbuddyOauthAccountQuota } from "@/components/settings/auth/AccountQuota";

type WorkBuddyRegion = "cn" | "global";

/** 每个账号最近一次「一键领取积分」的逐行结果 */
type ClaimRowResult =
  | { kind: "running" }
  | { kind: "claimed"; points: number }
  | { kind: "already" }
  | { kind: "pending" }
  | { kind: "unavailable" }
  | { kind: "error"; message: string };

interface WorkBuddyOAuthSectionProps {
  className?: string;
  region: WorkBuddyRegion;
  mode?: "manage" | "select";
  selectedAccountId?: string | null;
  onAccountSelect?: (accountId: string | null) => void;
  onManageAccounts?: () => void;
  helpSide?: "top" | "bottom";
}

import { useWorkBuddyOauth } from "./hooks/useWorkBuddyOauth";
import { workbuddyAppName } from "@/config/workbuddy";

export const WorkBuddyOAuthSection: React.FC<WorkBuddyOAuthSectionProps> = ({
  className,
  region,
  mode,
  selectedAccountId,
  onAccountSelect,
  onManageAccounts,
  helpSide,
}) => {
  const { t, i18n } = useTranslation();
  const authProvider =
    region === "cn" ? "workbuddy_cn_oauth" : "workbuddy_global_oauth";
  // 国际版统一叫 WorkBuddy AI；国内版沿用 WorkBuddy。
  const serviceName =
    region === "global"
      ? workbuddyAppName("global")
      : t("workbuddyOauth.serviceName", {
          defaultValue: workbuddyAppName("cn"),
        });
  const {
    accounts,
    defaultAccountId,
    hasAnyAccount,
    isAuthenticated,
    isStatusSuccess,
    isStatusError,
    pollingState,
    deviceCode,
    error,
    lastCompletedLogin,
    isPolling,
    isAddingAccount,
    isRemovingAccount,
    isSettingDefaultAccount,
    addAccount,
    reauthAccount,
    retryAuth,
    removeAccount,
    setDefaultAccount,
    cancelAuth,
    logout,
    refetchStatus,
  } = useWorkBuddyOauth(region);
  const accountUsers = useManagedAccountUsers(authProvider, defaultAccountId);
  const queryClient = useQueryClient();
  const [removeTarget, setRemoveTarget] =
    React.useState<ManagedAccountRemoveTarget | null>(null);
  const [claimingDailyReward, setClaimingDailyReward] = React.useState(false);
  const [refreshingPoints, setRefreshingPoints] = React.useState(false);
  const [claimResults, setClaimResults] = React.useState<
    Record<string, ClaimRowResult>
  >({});
  const resolvedMode = mode ?? (onAccountSelect ? "select" : "manage");

  const quotaKey = (accountId: string | "default") =>
    ["workbuddy_oauth", "quota", region, accountId] as const;

  const refreshQuotaSnapshots = async (
    targets: typeof accounts,
  ): Promise<{ refreshed: number; errors: string[] }> => {
    const errors: string[] = [];
    let refreshed = 0;
    const fallbackDefaultId = defaultAccountId ?? targets[0]?.id;
    for (const account of targets) {
      try {
        const quota = await subscriptionApi.getWorkbuddyOauthQuota(
          region,
          account.id,
        );
        queryClient.setQueryData(quotaKey(account.id), quota);
        if (account.id === fallbackDefaultId) {
          queryClient.setQueryData(quotaKey("default"), quota);
        }
        if (quota.success) {
          refreshed += 1;
        } else {
          errors.push(quota.error || `${account.login} 积分查询失败`);
        }
      } catch (error) {
        errors.push(
          `${account.login}：${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    return { refreshed, errors };
  };

  const refreshPoints = async () => {
    const targets = accounts.filter((account) => !account.requires_reauth);
    if (!targets.length || refreshingPoints || claimingDailyReward) return;
    setRefreshingPoints(true);
    try {
      const result = await refreshQuotaSnapshots(targets);
      if (result.errors.length > 0) {
        toast.error(
          t("workbuddyOauth.refreshPartialError", {
            refreshed: result.refreshed,
            error: result.errors[0],
            defaultValue:
              "部分账号积分刷新失败：{{error}}（已刷新 {{refreshed}} 个）",
          }),
        );
      } else {
        toast.success(
          t("workbuddyOauth.refreshSuccess", {
            refreshed: result.refreshed,
            defaultValue: "已刷新 {{refreshed}} 个账号的积分",
          }),
        );
      }
    } finally {
      setRefreshingPoints(false);
    }
  };

  const claimDailyReward = async () => {
    const targets = accounts.filter((account) => !account.requires_reauth);
    if (!targets.length || claimingDailyReward || refreshingPoints) return;
    setClaimingDailyReward(true);
    setClaimResults(
      Object.fromEntries(
        targets.map((account) => [account.id, { kind: "running" }]),
      ),
    );
    try {
      let claimed = 0;
      let already = 0;
      let pending = 0;
      let unavailable = 0;
      let points = 0;
      const errors: string[] = [];
      const setRowResult = (accountId: string, result: ClaimRowResult) => {
        setClaimResults((prev) => ({ ...prev, [accountId]: result }));
      };

      for (const account of targets) {
        try {
          const result = await authApi.workbuddyOauthClaimDailyReward(
            region,
            account.id,
          );
          points += result.points;
          if (result.status === "claimed") {
            claimed += 1;
            setRowResult(account.id, {
              kind: "claimed",
              points: result.points,
            });
          } else if (result.status === "already") {
            already += 1;
            setRowResult(account.id, { kind: "already" });
          } else if (result.status === "pending") {
            pending += 1;
            setRowResult(account.id, { kind: "pending" });
          } else {
            unavailable += 1;
            setRowResult(account.id, { kind: "unavailable" });
          }
        } catch (error) {
          const message =
            error instanceof Error ? error.message : String(error);
          errors.push(`${account.login}：${message}`);
          setRowResult(account.id, { kind: "error", message });
        }
      }

      const refreshed = await refreshQuotaSnapshots(targets);
      errors.push(...refreshed.errors);

      if (errors.length > 0) {
        toast.error(
          t("workbuddyOauth.claimPartialError", {
            claimed,
            already,
            pending,
            error: errors[0],
            defaultValue:
              "部分账号处理失败：{{error}}（已领取 {{claimed}} 个，已点亮 {{already}} 个，已提交 {{pending}} 个）",
          }),
        );
      } else if (claimed > 0) {
        toast.success(
          t("workbuddyOauth.claimSuccess", {
            claimed,
            points: new Intl.NumberFormat(i18n.language, {
              maximumFractionDigits: 2,
            }).format(points),
            defaultValue: "领取成功：{{claimed}} 个账号共 +{{points}} 积分",
          }),
        );
      } else if (pending > 0) {
        toast.success(
          t("workbuddyOauth.claimPending", {
            pending,
            defaultValue:
              "{{pending}} 个账号已上报活跃，奖励积分将在次日凌晨发放",
          }),
        );
      } else if (already > 0 && unavailable === 0) {
        toast.info(
          t("workbuddyOauth.claimAlready", {
            already,
            defaultValue: "{{already}} 个账号今日已领取或已点亮",
          }),
        );
      } else {
        toast.info(
          t("workbuddyOauth.claimUnavailable", {
            unavailable,
            defaultValue: "{{unavailable}} 个账号当前没有可领取的积分",
          }),
        );
      }
    } finally {
      setClaimingDailyReward(false);
    }
  };

  const confirmRemove = () => {
    const target = removeTarget;
    setRemoveTarget(null);
    if (!target) return;
    if (target.kind === "all") {
      logout();
      return;
    }
    removeAccount(target.accountId);
    if (selectedAccountId === target.accountId) onAccountSelect?.(null);
  };

  const removeDialog = (
    <ManagedAccountRemoveDialog
      target={removeTarget}
      serviceName={serviceName}
      users={
        removeTarget
          ? accountUsers(
              removeTarget.kind === "one"
                ? [removeTarget.accountId]
                : removeTarget.accountIds,
            )
          : []
      }
      othersRemain={accounts.length > 1}
      note={t("workbuddyOauth.removeNote", {
        defaultValue:
          "只删除 CC Switch 里保存的 WorkBuddy 登录凭据，不会退出官方客户端；绑定该账号的供应商卡会改为跟随默认账号。",
      })}
      pending={isRemovingAccount}
      onConfirm={confirmRemove}
      onCancel={() => setRemoveTarget(null)}
    />
  );

  const formatPoints = (value: number) =>
    new Intl.NumberFormat(i18n.language, {
      maximumFractionDigits: 2,
    }).format(value);

  const claimResultNode = (result: ClaimRowResult): React.ReactNode => {
    switch (result.kind) {
      case "running":
        return (
          <>
            <Loader2 className="h-3 w-3 shrink-0 text-fg-2 motion-safe:animate-spin" />
            <span className="text-fg-2">
              {t("workbuddyOauth.claimRowRunning", {
                defaultValue: "领取中…",
              })}
            </span>
          </>
        );
      case "claimed":
        return (
          <>
            <CheckCircle2 className="h-3 w-3 shrink-0 text-success-text" />
            <span className="text-success-text">
              {result.points > 0
                ? t("workbuddyOauth.claimRowClaimedPoints", {
                    points: formatPoints(result.points),
                    defaultValue: "已领取 +{{points}} 积分",
                  })
                : t("workbuddyOauth.claimRowClaimed", {
                    defaultValue: "已领取",
                  })}
            </span>
          </>
        );
      case "already":
        return (
          <>
            <CheckCircle2 className="h-3 w-3 shrink-0 text-fg-2" />
            <span className="text-fg-2">
              {t("workbuddyOauth.claimRowAlready", {
                defaultValue: "今日已领取或已点亮",
              })}
            </span>
          </>
        );
      case "pending":
        return (
          <>
            <Info className="h-3 w-3 shrink-0 text-fg-2" />
            <span className="text-fg-2">
              {t("workbuddyOauth.claimRowPending", {
                defaultValue: "已提交活跃，奖励积分次日凌晨发放",
              })}
            </span>
          </>
        );
      case "unavailable":
        return (
          <>
            <Info className="h-3 w-3 shrink-0 text-fg-3" />
            <span className="text-fg-3">
              {t("workbuddyOauth.claimRowUnavailable", {
                defaultValue: "当前没有可领取的积分",
              })}
            </span>
          </>
        );
      case "error":
        return (
          <>
            <CircleAlert className="h-3 w-3 shrink-0 text-danger-text" />
            <span
              className="min-w-0 truncate text-danger-text"
              title={result.message}
            >
              {t("workbuddyOauth.claimRowError", {
                error: result.message,
                defaultValue: "领取失败：{{error}}",
              })}
            </span>
          </>
        );
    }
  };

  if (resolvedMode === "manage") {
    const rows: GroupAccountRow[] = accounts.map((account) => {
      const date = signedInDate(account.authenticated_at, i18n.language);
      const needsReauth = account.requires_reauth;
      const claimResult = claimResults[account.id];
      return {
        id: account.id,
        login: account.login,
        avatarUrl: account.avatar_url,
        details: needsReauth
          ? [
              t("workbuddyOauth.reauthNote", {
                defaultValue: "登录凭据已失效，用到它的供应商无法调用",
              }),
            ]
          : [
              date
                ? t("authCenter.signedInOn", {
                    defaultValue: "{{date}}登录",
                    date,
                  })
                : null,
            ].filter(Boolean),
        isDefault: defaultAccountId === account.id,
        needsReauth,
        users: accountUsers([account.id]),
        feedback: claimResult ? claimResultNode(claimResult) : undefined,
        quota: needsReauth ? undefined : (
          <WorkbuddyOauthAccountQuota
            region={region}
            accountId={account.id}
            login={account.login}
          />
        ),
      };
    });

    return (
      <div className={className ?? ""}>
        <ManagedAccountsGroup
          slug={region === "cn" ? "workbuddy-cn" : "workbuddy-global"}
          name={serviceName}
          iconName="workbuddy"
          help={t("workbuddyOauth.groupHelp", {
            defaultValue:
              "用于 Claude Code、Codex 的 WorkBuddy 预设（OpenAI Chat 协议经本地路由转换），登录后按账号凭据调用。没指定账号的供应商用「默认」账号。",
          })}
          helpSide={helpSide}
          loginControl={
            hasAnyAccount ? (
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={
                    claimingDailyReward || refreshingPoints || isPolling
                  }
                  onClick={() => void claimDailyReward()}
                >
                  {claimingDailyReward ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Gift className="h-4 w-4" />
                  )}
                  {t("workbuddyOauth.claimDailyReward", {
                    defaultValue: "一键领取积分",
                  })}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={
                    claimingDailyReward || refreshingPoints || isPolling
                  }
                  onClick={() => void refreshPoints()}
                >
                  {refreshingPoints ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <RefreshCw className="h-4 w-4" />
                  )}
                  {t("workbuddyOauth.refreshPoints", {
                    defaultValue: "一键刷新积分",
                  })}
                </Button>
              </div>
            ) : undefined
          }
          accounts={rows}
          status={
            isStatusError ? "error" : isStatusSuccess ? "ready" : "loading"
          }
          statusErrorText={t("workbuddyOauth.statusLoadFailed", {
            defaultValue: "无法加载 WorkBuddy 账号状态，请重试。",
          })}
          onRetryStatus={() => void refetchStatus()}
          emptyText={t("authCenter.empty", {
            defaultValue: "还没有登录 {{service}} 账号。",
            service: serviceName,
          })}
          onAdd={addAccount}
          canReauth
          onReauth={(accountId) => reauthAccount(accountId)}
          onSetDefault={setDefaultAccount}
          settingDefault={isSettingDefaultAccount}
          onRemove={(accountId, login) =>
            setRemoveTarget({ kind: "one", accountId, login })
          }
          removing={isRemovingAccount}
          login={{
            starting: isAddingAccount && !isPolling,
            polling: isPolling,
            pollingState,
            deviceCode,
            error,
            onCancel: cancelAuth,
            onRetry: retryAuth,
            completedLogin: lastCompletedLogin,
            pendingNote: t("workbuddyOauth.groupPendingNote", {
              defaultValue:
                "已在浏览器打开 WorkBuddy 官方授权页；登录并确认后自动完成登录。",
            }),
          }}
        >
          {removeDialog}
        </ManagedAccountsGroup>
      </div>
    );
  }

  // select 模式：供应商表单里选账号 + 快捷登录
  const usableAccounts = accounts.filter((account) => !account.requires_reauth);

  return (
    <div className={"space-y-3 " + (className ?? "")}>
      <div className="flex items-center justify-between gap-2">
        <Label>
          {t("workbuddyOauth.authStatus", {
            service: serviceName,
            defaultValue: "{{service}} 账号认证",
          })}
        </Label>
        <div className="flex items-center gap-1.5">
          <Badge
            variant={isAuthenticated ? "default" : "secondary"}
            className={
              isAuthenticated
                ? "bg-success hover:bg-success"
                : hasAnyAccount
                  ? "border-warning text-warning-text"
                  : ""
            }
          >
            {isAuthenticated
              ? t("workbuddyOauth.accountCount", {
                  total: usableAccounts.length,
                  defaultValue: `${usableAccounts.length} 个可用账号`,
                })
              : hasAnyAccount
                ? t("workbuddyOauth.reauthRequired", {
                    defaultValue: "需要重新登录",
                  })
                : t("workbuddyOauth.notAuthenticated", {
                    defaultValue: "未登录",
                  })}
          </Badge>
          {onManageAccounts && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs"
              onClick={onManageAccounts}
            >
              <Settings2 className="mr-1 h-3.5 w-3.5" />
              {t("workbuddyOauth.manageAccounts", {
                defaultValue: "管理账号",
              })}
            </Button>
          )}
        </div>
      </div>

      {accounts.length > 0 && onAccountSelect && (
        <div className="space-y-1.5">
          <Label className="text-xs text-fg-2">
            {t("workbuddyOauth.selectAccount", { defaultValue: "使用账号" })}
          </Label>
          <Select
            value={selectedAccountId || "none"}
            onValueChange={(value) =>
              onAccountSelect(value === "none" ? null : value)
            }
          >
            <SelectTrigger
              aria-label={t("workbuddyOauth.selectAccount", {
                defaultValue: "使用账号",
              })}
            >
              <SelectValue
                placeholder={t("workbuddyOauth.selectAccountPlaceholder", {
                  defaultValue: "选择 WorkBuddy 账号",
                })}
              />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">
                {t("workbuddyOauth.useDefaultAccount", {
                  defaultValue: "跟随默认账号",
                })}
              </SelectItem>
              {accounts.map((account) => (
                <SelectItem
                  key={account.id}
                  value={account.id}
                  disabled={account.requires_reauth}
                >
                  <span className="flex items-center gap-2">
                    {account.requires_reauth ? (
                      <AlertTriangle className="h-3.5 w-3.5 text-warning-text" />
                    ) : (
                      <User className="h-3.5 w-3.5 text-fg-2" />
                    )}
                    <span>{account.login}</span>
                    {defaultAccountId === account.id && (
                      <span className="text-xs text-fg-3">
                        (
                        {t("workbuddyOauth.defaultTag", {
                          defaultValue: "默认",
                        })}
                        )
                      </span>
                    )}
                    {account.requires_reauth && (
                      <span className="text-xs text-warning-text">
                        (
                        {t("workbuddyOauth.expiredTag", {
                          defaultValue: "已失效",
                        })}
                        )
                      </span>
                    )}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}

      {isPolling && deviceCode ? (
        <div className="space-y-3 rounded-lg border bg-subtle p-4">
          <p className="text-center text-xs leading-relaxed text-fg-2">
            {t("workbuddyOauth.pendingNote", {
              defaultValue: "等待 WorkBuddy 授权中…",
            })}
          </p>
          {deviceCode.verification_uri && (
            <p className="text-center text-xs">
              <a
                href={deviceCode.verification_uri}
                rel="noopener noreferrer"
                onClick={(event) => {
                  event.preventDefault();
                  void import("@/lib/api").then(({ settingsApi }) =>
                    settingsApi
                      .openExternal(deviceCode.verification_uri)
                      .catch(() => undefined),
                  );
                }}
                className="text-fg-2 hover:underline"
              >
                {t("workbuddyOauth.reopenAuthPage", {
                  defaultValue: "重新打开授权页面",
                })}
              </a>
            </p>
          )}
          <div className="text-center">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={cancelAuth}
            >
              {t("common.cancel", "取消")}
            </Button>
          </div>
        </div>
      ) : (
        <Button
          type="button"
          variant="outline"
          className="w-full"
          disabled={isAddingAccount}
          onClick={addAccount}
        >
          {hasAnyAccount ? (
            <Plus className="h-4 w-4" />
          ) : (
            <Sparkles className="h-4 w-4" />
          )}
          {hasAnyAccount
            ? t("workbuddyOauth.addOrReauth", {
                defaultValue: "添加 WorkBuddy 账号 / 重新登录",
              })
            : t("workbuddyOauth.login", {
                defaultValue: "登录 WorkBuddy 账号",
              })}
        </Button>
      )}

      {pollingState === "error" && error && (
        <p className="text-xs text-danger-text">{error}</p>
      )}

      {removeDialog}
    </div>
  );
};
