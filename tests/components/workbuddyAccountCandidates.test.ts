import { describe, expect, it } from "vitest";
import type { Provider } from "@/types";
import type {
  ManagedAuthAccount,
  ManagedAuthProvider,
  ManagedAuthStatus,
} from "@/lib/api/auth";
import {
  buildWorkBuddyAccountCandidates,
  buildWorkBuddyAccountProviderPayload,
  isWorkBuddyAccountCandidateId,
  workbuddyAccountCandidateId,
} from "@/components/providers/workbuddyAccountCandidates";

const account = (
  provider: ManagedAuthProvider,
  id: string,
  login: string,
  requiresReauth = false,
): ManagedAuthAccount => ({
  id,
  provider,
  login,
  avatar_url: null,
  authenticated_at: 0,
  is_default: false,
  github_domain: "",
  requires_reauth: requiresReauth,
});

const status = (
  provider: ManagedAuthProvider,
  defaultAccountId: string | null,
  accounts: ManagedAuthAccount[],
): ManagedAuthStatus => ({
  provider,
  authenticated: true,
  default_account_id: defaultAccountId,
  accounts,
});

const cnStatus = status("workbuddy_cn_oauth", "cn-cong", [
  account("workbuddy_cn_oauth", "cn-cong", "cong"),
  account("workbuddy_cn_oauth", "cn-ff", "ff"),
  account("workbuddy_cn_oauth", "cn-wife", "老婆"),
  account("workbuddy_cn_oauth", "cn-expired", "expired", true),
]);

const globalStatus = status("workbuddy_global_oauth", "gl-apple", [
  account("workbuddy_global_oauth", "gl-apple", "苹果313908276"),
  account("workbuddy_global_oauth", "gl-x", "x_domer_cc"),
  account("workbuddy_global_oauth", "gl-github", "github_Lc"),
]);

const cnTemplate: Provider = {
  id: "cn-card",
  name: "WorkBuddy 国内版",
  websiteUrl: "https://www.workbuddy.cn",
  notes: "旧账号备注",
  category: "third_party",
  icon: "workbuddy",
  iconColor: "#2563EB",
  settingsConfig: {
    auth: {},
    config: 'model = "glm-5.3-flash"',
    modelCatalog: { models: [{ model: "glm-5.3-flash" }] },
  },
  meta: {
    providerType: "workbuddy_cn_oauth",
    apiFormat: "openai_chat",
    authBinding: {
      source: "managed_account",
      authProvider: "workbuddy_cn_oauth",
      accountId: "cn-cong",
    },
  },
};

// 国际版卡没绑具体账号：跟随默认账号
const globalTemplate: Provider = {
  id: "global-card",
  name: "WorkBuddy AI",
  websiteUrl: "https://www.workbuddy.ai",
  category: "third_party",
  icon: "workbuddy",
  iconColor: "#1D4ED8",
  settingsConfig: { auth: {}, config: 'model = "gpt-5.4"' },
  meta: {
    providerType: "workbuddy_global_oauth",
    apiFormat: "openai_chat",
  },
};

describe("buildWorkBuddyAccountCandidates", () => {
  it("lists unbound accounts of both editions and skips covered / expired ones", () => {
    const candidates = buildWorkBuddyAccountCandidates({
      app: "codex",
      providers: [cnTemplate, globalTemplate],
      stackMemberIds: new Set(["cn-card"]),
      statuses: {
        workbuddy_cn_oauth: cnStatus,
        workbuddy_global_oauth: globalStatus,
      },
    });

    // cong 被国内版卡显式绑定；苹果是国际版卡跟随的默认账号
    expect(candidates.map((candidate) => candidate.login)).toEqual([
      "ff",
      "老婆",
      "x_domer_cc",
      "github_Lc",
    ]);
    expect(
      candidates.every((candidate) =>
        isWorkBuddyAccountCandidateId(candidate.provider.id),
      ),
    ).toBe(true);

    const ff = candidates[0];
    expect(ff.provider).toMatchObject({
      id: workbuddyAccountCandidateId("workbuddy_cn_oauth", "cn-ff"),
      name: "WorkBuddy 国内版 · ff",
      icon: "workbuddy",
      websiteUrl: "https://www.workbuddy.cn",
      meta: {
        providerType: "workbuddy_cn_oauth",
        apiFormat: "openai_chat",
        authBinding: {
          source: "managed_account",
          authProvider: "workbuddy_cn_oauth",
          accountId: "cn-ff",
        },
      },
    });
    expect(ff.templateProviderId).toBe("cn-card");
    expect(ff.provider.settingsConfig).toEqual(cnTemplate.settingsConfig);
    expect(ff.provider.settingsConfig).not.toBe(cnTemplate.settingsConfig);

    const global = candidates[2];
    expect(global.provider.name).toBe("WorkBuddy AI · x_domer_cc");
    expect(global.provider.meta?.authBinding).toEqual({
      source: "managed_account",
      authProvider: "workbuddy_global_oauth",
      accountId: "gl-x",
    });
    expect(global.templateProviderId).toBe("global-card");
  });

  it("only emits candidates for Claude Code and Codex when the edition has a template", () => {
    expect(
      buildWorkBuddyAccountCandidates({
        app: "gemini",
        providers: [cnTemplate, globalTemplate],
        stackMemberIds: new Set(),
        statuses: {
          workbuddy_cn_oauth: cnStatus,
          workbuddy_global_oauth: globalStatus,
        },
      }),
    ).toEqual([]);

    const onlyCn = buildWorkBuddyAccountCandidates({
      app: "claude",
      providers: [cnTemplate],
      stackMemberIds: new Set(),
      statuses: {
        workbuddy_cn_oauth: cnStatus,
        workbuddy_global_oauth: globalStatus,
      },
    });
    expect(onlyCn.map((candidate) => candidate.login)).toEqual(["ff", "老婆"]);
  });

  it("strips an account suffix from the template name before composing the new card name", () => {
    const boundTemplate: Provider = {
      ...cnTemplate,
      name: "WorkBuddy 国内版 · cong",
    };
    const candidates = buildWorkBuddyAccountCandidates({
      app: "codex",
      providers: [boundTemplate],
      stackMemberIds: new Set(),
      statuses: { workbuddy_cn_oauth: cnStatus },
    });
    expect(candidates[0].provider.name).toBe("WorkBuddy 国内版 · ff");
    expect(candidates[0].templateProviderId).toBe("cn-card");
  });
});

describe("buildWorkBuddyAccountProviderPayload", () => {
  it("clones the template config and binds the candidate account without copying notes", () => {
    const candidates = buildWorkBuddyAccountCandidates({
      app: "codex",
      providers: [cnTemplate],
      stackMemberIds: new Set(["cn-card"]),
      statuses: { workbuddy_cn_oauth: cnStatus },
    });
    const candidate = candidates[0];
    const payload = buildWorkBuddyAccountProviderPayload(cnTemplate, candidate);

    expect(payload.name).toBe("WorkBuddy 国内版 · ff");
    expect(payload).not.toHaveProperty("notes");
    expect(payload.settingsConfig).toEqual(cnTemplate.settingsConfig);
    expect(payload.settingsConfig).not.toBe(cnTemplate.settingsConfig);
    expect(payload.meta).toMatchObject({
      providerType: "workbuddy_cn_oauth",
      apiFormat: "openai_chat",
      authBinding: {
        source: "managed_account",
        authProvider: "workbuddy_cn_oauth",
        accountId: "cn-ff",
      },
    });
    // 模板自己的绑定不会被带进新卡
    expect(payload.meta?.authBinding?.accountId).toBe("cn-ff");
  });
});
