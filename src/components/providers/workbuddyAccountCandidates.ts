import type { Provider } from "@/types";
import type { AppId } from "@/lib/api";
import type { ManagedAuthStatus } from "@/lib/api/auth";
import { resolveManagedAccountId } from "@/lib/authBinding";

export type WorkBuddyAccountAuthProvider =
  | "workbuddy_cn_oauth"
  | "workbuddy_global_oauth";

export type WorkBuddyOAuthRegion = "cn" | "global";

/** 仅用于聚合页「可添加」的虚拟卡片 id 前缀；点「添加」后会生成真实供应商行。 */
const WORKBUDDY_ACCOUNT_CANDIDATE_PREFIX = "workbuddy-account-candidate:";

export const WORKBUDDY_ACCOUNT_AUTH_PROVIDERS: readonly WorkBuddyAccountAuthProvider[] =
  ["workbuddy_cn_oauth", "workbuddy_global_oauth"];

export const workbuddyAccountCandidateId = (
  authProvider: WorkBuddyAccountAuthProvider,
  accountId: string,
) => `${WORKBUDDY_ACCOUNT_CANDIDATE_PREFIX}${authProvider}:${accountId}`;

export const isWorkBuddyAccountCandidateId = (providerId: string) =>
  providerId.startsWith(WORKBUDDY_ACCOUNT_CANDIDATE_PREFIX);

export interface WorkBuddyAccountCandidate {
  /** 列表里展示用的虚拟供应商，不是库里的行。 */
  provider: Provider;
  authProvider: WorkBuddyAccountAuthProvider;
  region: WorkBuddyOAuthRegion;
  accountId: string;
  login: string;
  /** 生成真实供应商卡时复制配置的模板卡。 */
  templateProviderId: string;
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function regionOf(
  authProvider: WorkBuddyAccountAuthProvider,
): WorkBuddyOAuthRegion {
  return authProvider === "workbuddy_cn_oauth" ? "cn" : "global";
}

/**
 * 聚合页里把「还没被任何供应商卡用到的 WorkBuddy 账号」列成可添加的账号卡。
 *
 * 每个 WorkBuddy 账号要单独分流就得绑定成独立供应商卡（同小浣熊多账号）。已被显式绑定的账号、
 * 以及被「跟随默认账号」的卡用着的默认账号都算已覆盖；其余账号按同版本现有卡克隆一份配置
 * （模型目录等照搬），生成的卡只差把 authBinding 绑到该账号上。
 */
export function buildWorkBuddyAccountCandidates(input: {
  app: AppId;
  providers: readonly Provider[];
  stackMemberIds: ReadonlySet<string>;
  statuses: Partial<
    Record<WorkBuddyAccountAuthProvider, ManagedAuthStatus | undefined>
  >;
}): WorkBuddyAccountCandidate[] {
  if (input.app !== "claude" && input.app !== "codex") return [];

  const candidates: WorkBuddyAccountCandidate[] = [];

  for (const authProvider of WORKBUDDY_ACCOUNT_AUTH_PROVIDERS) {
    const status = input.statuses[authProvider];
    if (!status) continue;

    const usableAccounts = status.accounts.filter(
      (account) => account.login && !account.requires_reauth,
    );
    if (usableAccounts.length === 0) continue;
    const usableIds = new Set(usableAccounts.map((account) => account.id));

    const regionProviders = input.providers.filter(
      (provider) =>
        provider.meta?.providerType === authProvider &&
        !isWorkBuddyAccountCandidateId(provider.id),
    );
    if (regionProviders.length === 0) continue;

    // 已被供应商卡覆盖的账号：显式绑定到它的卡，或没绑账号（跟随默认）的卡吃掉的默认账号
    const covered = new Set<string>();
    let hasDefaultFollower = false;
    for (const provider of regionProviders) {
      const boundId = resolveManagedAccountId(
        provider.meta,
        authProvider,
      )?.trim();
      if (boundId) {
        if (usableIds.has(boundId)) covered.add(boundId);
      } else {
        hasDefaultFollower = true;
      }
    }
    const defaultId = status.default_account_id?.trim();
    if (hasDefaultFollower && defaultId && usableIds.has(defaultId)) {
      covered.add(defaultId);
    }

    const missingAccounts = usableAccounts.filter(
      (account) => !covered.has(account.id),
    );
    if (missingAccounts.length === 0) continue;

    // 克隆模板：优先已在聚合名单里的卡，其次名字没带账号后缀的「原始」卡
    const looksLikeBaseName = (provider: Provider) =>
      !usableAccounts.some(
        (account) =>
          account.login.length > 0 && provider.name.includes(account.login),
      );
    const stacked = regionProviders.filter((provider) =>
      input.stackMemberIds.has(provider.id),
    );
    const template =
      stacked.find(looksLikeBaseName) ??
      stacked[0] ??
      regionProviders.find(looksLikeBaseName) ??
      regionProviders[0];

    let baseName = template.name;
    for (const account of usableAccounts) {
      const suffix = ` · ${account.login}`;
      if (baseName.endsWith(suffix)) {
        baseName = baseName.slice(0, -suffix.length);
        break;
      }
    }

    for (const account of missingAccounts) {
      const name =
        baseName.includes(account.login) || !account.login
          ? baseName
          : `${baseName} · ${account.login}`;
      const provider: Provider = {
        id: workbuddyAccountCandidateId(authProvider, account.id),
        name,
        settingsConfig: cloneJson(template.settingsConfig ?? {}),
        websiteUrl: template.websiteUrl,
        category: template.category ?? "third_party",
        icon: template.icon ?? "workbuddy",
        iconColor: template.iconColor,
        meta: {
          ...cloneJson(template.meta ?? {}),
          providerType: authProvider,
          apiFormat: "openai_chat",
          authBinding: {
            source: "managed_account",
            authProvider,
            accountId: account.id,
          },
        },
      };
      candidates.push({
        provider,
        authProvider,
        region: regionOf(authProvider),
        accountId: account.id,
        login: account.login,
        templateProviderId: template.id,
      });
    }
  }

  return candidates;
}

/** 按模板卡生成绑定到该账号的真实供应商（不含 id / createdAt，由添加接口生成）。 */
export function buildWorkBuddyAccountProviderPayload(
  template: Provider,
  candidate: WorkBuddyAccountCandidate,
): Omit<Provider, "id"> {
  return {
    name: candidate.provider.name,
    settingsConfig: cloneJson(template.settingsConfig ?? {}),
    websiteUrl: template.websiteUrl,
    category: template.category ?? "third_party",
    icon: template.icon ?? "workbuddy",
    iconColor: template.iconColor,
    meta: {
      ...cloneJson(template.meta ?? {}),
      providerType: candidate.authProvider,
      apiFormat: "openai_chat",
      authBinding: {
        source: "managed_account",
        authProvider: candidate.authProvider,
        accountId: candidate.accountId,
      },
    },
  };
}
