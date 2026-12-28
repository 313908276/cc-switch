import React from "react";
import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { toast } from "@/lib/toast";
import { authApi } from "@/lib/api";
import { extractErrorMessage } from "@/utils/errorUtils";
import { Button } from "@/components/ui/button";
import { Notice } from "@/components/ui/notice";
import { useManagedAuth } from "@/components/providers/forms/hooks/useManagedAuth";
import {
  ManagedAccountRemoveDialog,
  type ManagedAccountRemoveTarget,
} from "@/components/providers/forms/ManagedAccountRemoveDialog";
import {
  ManagedAccountsGroup,
  type GroupAccountRow,
} from "@/components/settings/auth/ManagedAccountsGroup";
import { signedInDate } from "@/components/settings/auth/accountDetails";
import { useManagedAccountUsers } from "@/components/providers/forms/hooks/useManagedAccountUsers";

const PROVIDER = "raccoon_account";

/** 和授权中心的「小浣熊客户端」分组共用缓存 */
const RACCOON_LIVE_KEY = ["raccoon-account-live"] as const;

/**
 * 已经提示过的「重新登录」结果（按 id）。后端会把结果留一会儿，别处也可能读到同一份状态，
 * 这里保证同一次结果只弹一次。
 */
const notifiedReauth = new Set<number>();

/** 添加账号后要给用户看的下一步：当前号已收录（想加另一个）、或客户端没登录。 */
type AddHint = "already" | "signedOut" | null;

interface RaccoonAccountSectionProps {
  helpSide?: "top" | "bottom";
}

const message = (error: unknown) =>
  extractErrorMessage(error) ||
  (error instanceof Error ? error.message : String(error));

/**
 * 授权中心的「小浣熊客户端」分组：收录小浣熊客户端（商汤小浣熊桌面端）`auth.json` 的快照，
 * 在多个账号之间切换（写回某个账号的整份登录凭据，重启客户端生效）。
 * 客户端不提供账号密码登录接口，CC Switch 不能替它登录，只能收录它当前登着的账号。
 */
export function RaccoonAccountSection({
  helpSide,
}: RaccoonAccountSectionProps) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const appName = t("authCenter.raccoon.name", {
    defaultValue: "小浣熊客户端",
  });
  const {
    accounts,
    defaultAccountId,
    isStatusSuccess,
    isStatusError,
    isRemovingAccount,
    removeAccount,
    refetchStatus,
  } = useManagedAuth(PROVIDER);
  const accountUsers = useManagedAccountUsers(PROVIDER, defaultAccountId);
  const { data: live } = useQuery({
    queryKey: RACCOON_LIVE_KEY,
    queryFn: authApi.raccoonAccountLiveState,
    refetchInterval: 5000,
  });
  const [addHint, setAddHint] = React.useState<AddHint>(null);
  const [removeTarget, setRemoveTarget] =
    React.useState<ManagedAccountRemoveTarget | null>(null);
  const [switching, setSwitching] = React.useState(false);
  const switchBusy = React.useRef(false);

  const refresh = async () => {
    await refetchStatus();
    await queryClient.invalidateQueries({ queryKey: RACCOON_LIVE_KEY });
  };

  const openApp = () =>
    authApi.raccoonAccountOpenApp().catch((error) => {
      toast.error(message(error));
    });

  const noClientDetected =
    live !== undefined &&
    live.installed === false &&
    accounts.length === 0 &&
    !live.signedIn;

  const importMutation = useMutation({
    mutationFn: () => authApi.raccoonAccountImportCurrent(),
    onSuccess: async (result) => {
      if (result.created) {
        setAddHint(null);
        toast.success(
          t("authCenter.toast.added", {
            defaultValue: "已添加 {{service}} 账号。",
            service: appName,
          }),
        );
      } else {
        setAddHint("already");
      }
      await refresh();
    },
    onError: async (error) => {
      // 没登录时换成带「打开客户端」的提示，其他错误照常弹出
      const state = await authApi.raccoonAccountLiveState().catch(() => null);
      if (state && !state.signedIn) setAddHint("signedOut");
      else toast.error(message(error));
      await refresh();
    },
  });

  const prepareMutation = useMutation({
    mutationFn: () => authApi.raccoonAccountPrepareNewLogin(),
    onSuccess: async () => {
      setAddHint(null);
      toast.success(
        t("authCenter.raccoon.preparedNewLogin", {
          defaultValue:
            "已收录当前账号，{{app}} 打开后会停在登录页。登录另一个账号后，它会自动出现在账号列表里。",
          app: appName,
        }),
      );
      await refresh();
      await openApp();
    },
    onError: async (error) => {
      const state = await authApi.raccoonAccountLiveState().catch(() => null);
      if (state?.running) {
        toast.error(
          t("authCenter.raccoon.runningTitle", {
            defaultValue: "{{app}} 正在运行，没法让它停在登录页",
            app: appName,
          }),
          {
            description: t("authCenter.raccoon.runningBody", {
              defaultValue:
                "切换账号或登录另一个账号前，请先完全退出 {{app}}，否则它会把当前登录写回去。",
              app: appName,
            }),
            closeButton: true,
          },
        );
      } else {
        toast.error(message(error));
      }
      await refresh();
    },
  });

  const accountById = (accountId: string) =>
    accounts.find((account) => account.id === accountId);

  const accountLogin = (accountId: string) =>
    accountById(accountId)?.login ?? accountId;

  // 重新登录：走「登录另一个账号」的流程，并让后端记住目标账号。之后登回它时替换它的旧快照，
  // 登进了别的号就按普通收录处理；结果经 live 状态的 `reauth` 回来。
  const reauthMutation = useMutation({
    mutationFn: (accountId: string) =>
      authApi.raccoonAccountPrepareNewLogin(accountId),
    onSuccess: async (_captured, accountId) => {
      setAddHint(null);
      toast.success(
        t("authCenter.raccoon.reauthPrepared", {
          defaultValue:
            "{{app}} 打开后会停在登录页。请登录 {{login}}，登录后 CC Switch 会用新的登录替换它的快照。",
          app: appName,
          login: accountLogin(accountId),
        }),
      );
      await refresh();
      await openApp();
    },
    onError: async (error, accountId) => {
      // 客户端正在运行时没法让它停在登录页：说明可以在客户端里直接重新登录（目标已记下）
      const state = await authApi.raccoonAccountLiveState().catch(() => null);
      if (state?.running) {
        toast.error(
          t("authCenter.raccoon.reauthRunningTitle", {
            defaultValue: "{{app}} 正在运行，没法让它停在登录页",
            app: appName,
          }),
          {
            description: t("authCenter.raccoon.reauthRunningBody", {
              defaultValue:
                "可以先完全退出 {{app}} 再点「重新登录」；也可以直接在 {{app}} 里退出当前账号、重新登录 {{login}}，CC Switch 会自动替换它的快照。",
              app: appName,
              login: accountLogin(accountId),
            }),
            closeButton: true,
          },
        );
      } else {
        toast.error(message(error));
      }
      await refresh();
    },
  });

  const reauthOutcome = live?.reauth ?? null;
  React.useEffect(() => {
    if (!reauthOutcome || notifiedReauth.has(reauthOutcome.id)) return;
    notifiedReauth.add(reauthOutcome.id);
    if (reauthOutcome.sameAccount) {
      toast.success(
        t("authCenter.toast.reauthed", {
          defaultValue: "{{login}} 已重新登录。",
          login: reauthOutcome.login,
        }),
      );
    } else {
      const values = {
        target: reauthOutcome.targetLogin,
        login: reauthOutcome.login,
      };
      toast.warning(
        reauthOutcome.created
          ? t("authCenter.toast.reauthOtherAdded", {
              defaultValue:
                "登录的不是 {{target}}，已把 {{login}} 作为新账号收录。",
              ...values,
            })
          : t("authCenter.toast.reauthOtherUpdated", {
              defaultValue:
                "登录的不是 {{target}}，{{login}} 已在列表里，副本已更新。",
              ...values,
            }),
      );
    }
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reauthOutcome, refetchStatus, queryClient, t]);

  // 切换账号：写回目标账号的整份登录凭据。客户端在运行时先拦下来提示退出（否则它会把当前登录写回去）。
  const switchToAccount = async (accountId: string, login: string) => {
    if (switchBusy.current) return;
    switchBusy.current = true;
    setSwitching(true);
    try {
      const state = await authApi.raccoonAccountLiveState().catch(() => null);
      if (state?.running) {
        toast.error(
          t("authCenter.raccoon.quitFirstTitle", {
            defaultValue: "请先退出 {{app}} 再切换账号",
            app: appName,
          }),
          {
            description: t("authCenter.raccoon.quitFirstBody", {
              defaultValue:
                "完全退出 {{app}} 后再切换，否则它会把当前登录写回去。",
              app: appName,
            }),
            closeButton: true,
          },
        );
        return;
      }
      await authApi.authSetDefaultAccount(PROVIDER, accountId);
      toast.success(
        t("authCenter.raccoon.switched", {
          defaultValue:
            "已切换到「{{login}}」，下次打开 {{app}} 会使用这个账号。",
          login,
          app: appName,
        }),
        {
          duration: 8000,
          closeButton: true,
          action: {
            label: t("authCenter.raccoon.openApp", {
              defaultValue: "打开 {{app}}",
              app: appName,
            }),
            onClick: () => void openApp(),
          },
        },
      );
    } catch (error) {
      toast.error(
        t("authCenter.raccoon.switchFailed", {
          defaultValue: "切换账号失败",
        }),
        {
          description: message(error),
          closeButton: true,
        },
      );
    } finally {
      switchBusy.current = false;
      setSwitching(false);
      await refresh();
    }
  };

  const confirmRemove = () => {
    const target = removeTarget;
    setRemoveTarget(null);
    if (target?.kind === "one") removeAccount(target.accountId);
  };

  const rows: GroupAccountRow[] = accounts.map((account) => {
    const date = signedInDate(account.authenticated_at, i18n.language);
    const details: React.ReactNode[] = account.requires_reauth
      ? [
          t("authCenter.raccoon.expiredNote", {
            defaultValue: "登录已过期，点「重新登录」后在 {{app}} 里登录这个号",
            app: appName,
          }),
        ]
      : date
        ? [
            t("authCenter.raccoon.addedOn", {
              defaultValue: "{{date}}收录",
              date,
            }),
          ]
        : [];
    return {
      id: account.id,
      login: account.login,
      avatarUrl: account.avatar_url,
      details,
      isDefault: account.is_default || defaultAccountId === account.id,
      needsReauth: account.requires_reauth,
      users: accountUsers([account.id]),
    };
  });

  const uncollectedLogin =
    live?.signedIn && live.recognized && !live.imported
      ? (live.uncollectedLogin ?? appName)
      : null;

  const liveNotice = live?.running ? (
    <Notice
      tone="neutral"
      title={t("authCenter.raccoon.runningClientTitle", {
        defaultValue: "{{app}} 正在运行",
        app: appName,
      })}
    >
      {t("authCenter.raccoon.runningClientBody", {
        defaultValue:
          "切换账号或登录另一个账号前，请先完全退出 {{app}}，否则它会把当前登录写回去。",
        app: appName,
      })}
    </Notice>
  ) : live?.signedIn && !live.recognized ? (
    <Notice
      tone="warning"
      title={t("authCenter.raccoon.unrecognizedTitle", {
        defaultValue: "认不出 {{app}} 当前登录的账号",
        app: appName,
      })}
    >
      {t("authCenter.raccoon.unrecognizedBody", {
        defaultValue:
          "登录文件的格式可能变了，暂时不能收录。在切换到别的账号前会把它原样暂存。",
      })}
    </Notice>
  ) : noClientDetected ? (
    <Notice
      tone="warning"
      title={t("authCenter.raccoon.notInstalledTitle", {
        defaultValue: "未检测到 {{app}}",
        app: appName,
      })}
    >
      {t("authCenter.raccoon.notInstalledBody", {
        defaultValue:
          "未在本机找到 {{app}} 的安装或登录记录。安装并在客户端里登录后，回到这里点「添加账号」收录。",
      })}
    </Notice>
  ) : null;

  const addHintPanel = addHint && (
    <div className="mx-3 mb-3">
      <Notice
        tone="neutral"
        title={
          addHint === "already"
            ? t("authCenter.raccoon.alreadyTitle", {
                defaultValue: "当前登录的账号已在列表里（快照已更新）",
              })
            : t("authCenter.raccoon.signedOutTitle", {
                defaultValue: "{{app}} 当前没有登录",
                app: appName,
              })
        }
        onDismiss={() => setAddHint(null)}
        dismissLabel={t("common.close", { defaultValue: "关闭" })}
        actions={
          <>
            {addHint === "already" && (
              <Button
                type="button"
                variant="neutral"
                size="compact"
                disabled={prepareMutation.isPending}
                onClick={() => prepareMutation.mutate()}
              >
                {t("authCenter.raccoon.prepareNewLogin", {
                  defaultValue: "登录另一个账号",
                })}
              </Button>
            )}
            <Button
              type="button"
              variant="quiet"
              size="compact"
              className="gap-1"
              onClick={() => void openApp()}
            >
              <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.5} />
              {t("authCenter.raccoon.openApp", {
                defaultValue: "打开 {{app}}",
                app: appName,
              })}
            </Button>
          </>
        }
      >
        {addHint === "already"
          ? t("authCenter.raccoon.alreadyBody", {
              defaultValue:
                "要添加另一个账号：先完全退出 {{app}}，点「登录另一个账号」（CC Switch 只在本机让 {{app}} 停在登录页，不会在服务端登出当前账号），在 {{app}} 里登录另一个账号，再回来点「添加账号」。",
              app: appName,
            })
          : t("authCenter.raccoon.signedOutBody", {
              defaultValue: "在 {{app}} 里登录后，回到这里点「添加账号」收录。",
              app: appName,
            })}
      </Notice>
    </div>
  );

  return (
    <ManagedAccountsGroup
      slug="raccoon-client"
      name={appName}
      iconName="raccoon"
      help={t("authCenter.group.raccoonClientHelp", {
        defaultValue:
          "小浣熊客户端（商汤小浣熊桌面端）的官方登录。CC Switch 不能替小浣熊客户端登录，只能收录它当前登着的账号（整组登录文件的快照）。要切换账号，先完全退出小浣熊客户端，在账号的「…」里选「切换小浣熊客户端到这个账号」，再重新打开小浣熊客户端即可。快照只在这台电脑上有效，不会随云同步。",
      })}
      helpSide={helpSide}
      accounts={rows}
      status={isStatusError ? "error" : isStatusSuccess ? "ready" : "loading"}
      statusErrorText={t("authCenter.raccoon.statusLoadFailed", {
        defaultValue: "无法读取 {{app}} 账号，请重试。",
        app: appName,
      })}
      onRetryStatus={() => void refresh()}
      notice={
        liveNotice || uncollectedLogin ? (
          <div className="space-y-2">
            {liveNotice}
            {uncollectedLogin && (
              <Notice
                tone="neutral"
                title={t("authCenter.raccoon.notImportedTitle", {
                  defaultValue: "{{app}} 当前登着 {{login}}，还没收录到这里。",
                  app: appName,
                  login: uncollectedLogin,
                })}
                actions={
                  <Button
                    type="button"
                    variant="neutral"
                    size="compact"
                    disabled={importMutation.isPending}
                    onClick={() => importMutation.mutate()}
                  >
                    {t("authCenter.raccoon.importNow", {
                      defaultValue: "收录",
                    })}
                  </Button>
                }
              />
            )}
          </div>
        ) : null
      }
      emptyText={t("authCenter.raccoon.empty", {
        defaultValue:
          "还没有 {{app}} 账号。先在 {{app}} 里登录，再点「添加账号」收录当前登录的账号。",
        app: appName,
      })}
      onAdd={() => importMutation.mutate()}
      chooser={addHintPanel || undefined}
      defaultLabel={t("authCenter.raccoon.defaultLabel", {
        defaultValue: "{{app}}在用",
        app: appName,
      })}
      setDefaultLabel={t("authCenter.raccoon.setDefaultLabel", {
        defaultValue: "切换{{app}}到这个账号",
        app: appName,
      })}
      onSetDefault={(accountId) =>
        void switchToAccount(accountId, accountLogin(accountId))
      }
      canReauth
      onReauth={(accountId) => {
        if (!reauthMutation.isPending) reauthMutation.mutate(accountId);
      }}
      settingDefault={switching}
      onRemove={(accountId, login) =>
        setRemoveTarget({ kind: "one", accountId, login })
      }
      removing={isRemovingAccount}
      login={{
        starting: false,
        polling: false,
        pollingState: "idle",
        deviceCode: null,
        error: null,
        onCancel: () => {},
        onRetry: () => importMutation.mutate(),
      }}
    >
      <p className="m-0 border-t border-border py-2.5 pe-3 ps-4 text-caption text-fg-2">
        {t("authCenter.raccoon.localOnly", {
          defaultValue:
            "快照只在这台电脑上有效（登录凭据绑定本机），不会随云同步，换电脑后需要重新收录。",
        })}
      </p>
      <ManagedAccountRemoveDialog
        target={removeTarget}
        serviceName={appName}
        users={
          removeTarget?.kind === "one"
            ? accountUsers([removeTarget.accountId])
            : []
        }
        othersRemain={accounts.length > 1}
        note={t("authCenter.raccoon.removeNote", {
          defaultValue: "只删除 CC Switch 里的快照，不会让 {{app}} 退出登录。",
          app: appName,
        })}
        pending={isRemovingAccount}
        onConfirm={confirmRemove}
        onCancel={() => setRemoveTarget(null)}
      />
    </ManagedAccountsGroup>
  );
}
