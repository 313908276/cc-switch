import React from "react";
import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { WorkBuddyOAuthSection } from "@/components/providers/forms/WorkBuddyOAuthSection";
import { createTestQueryClient } from "../utils/testQueryClient";

const mocks = vi.hoisted(() => ({
  claimDailyReward: vi.fn(),
  getQuota: vi.fn(),
  useWorkBuddyOauth: vi.fn(),
}));

vi.mock("@/lib/api", () => ({
  authApi: {
    workbuddyOauthClaimDailyReward: mocks.claimDailyReward,
  },
}));

vi.mock("@/lib/api/subscription", () => ({
  subscriptionApi: {
    getWorkbuddyOauthQuota: mocks.getQuota,
  },
}));

vi.mock("@/components/providers/forms/hooks/useWorkBuddyOauth", () => ({
  useWorkBuddyOauth: mocks.useWorkBuddyOauth,
}));

vi.mock("@/components/providers/forms/hooks/useManagedAccountUsers", () => ({
  useManagedAccountUsers: () => () => [],
}));

vi.mock("@/components/providers/forms/ManagedAccountRemoveDialog", () => ({
  ManagedAccountRemoveDialog: () => null,
}));

vi.mock("@/components/settings/auth/AccountQuota", () => ({
  WorkbuddyOauthAccountQuota: () => null,
}));

vi.mock("@/components/settings/auth/ManagedAccountsGroup", () => ({
  ManagedAccountsGroup: ({
    name,
    accounts,
    loginControl,
  }: {
    name: string;
    accounts: Array<{
      id: string;
      login: string;
      feedback?: React.ReactNode;
    }>;
    loginControl?: React.ReactNode;
  }) => (
    <section aria-label={name}>
      {loginControl}
      {accounts.map((account) => (
        <div key={account.id}>
          <span>{account.login}</span>
          {account.feedback}
        </div>
      ))}
    </section>
  ),
}));

const account = (id: string, login: string, isDefault = false) => ({
  id,
  provider: "workbuddy_cn_oauth" as const,
  login,
  avatar_url: null,
  authenticated_at: 0,
  is_default: isDefault,
  github_domain: "workbuddy",
  requires_reauth: false,
});

function makeHookResult(accounts: ReturnType<typeof account>[]) {
  return {
    accounts,
    defaultAccountId: accounts.find((item) => item.is_default)?.id ?? null,
    hasAnyAccount: accounts.length > 0,
    isAuthenticated: accounts.length > 0,
    isStatusSuccess: true,
    isStatusError: false,
    pollingState: "idle" as const,
    deviceCode: null,
    error: null,
    lastCompletedLogin: null,
    isPolling: false,
    isAddingAccount: false,
    isRemovingAccount: false,
    isSettingDefaultAccount: false,
    addAccount: vi.fn(),
    reauthAccount: vi.fn(),
    retryAuth: vi.fn(),
    removeAccount: vi.fn(),
    setDefaultAccount: vi.fn(),
    cancelAuth: vi.fn(),
    logout: vi.fn(),
    refetchStatus: vi.fn(),
  };
}

describe("WorkBuddy OAuth daily reward controls", () => {
  beforeEach(() => {
    mocks.claimDailyReward.mockReset();
    mocks.getQuota.mockReset();
    mocks.getQuota.mockResolvedValue({
      success: true,
      availableCredits: 100,
      totalCredits: 100,
      requiresReauth: false,
      error: null,
      queriedAt: Date.now(),
    });
    mocks.useWorkBuddyOauth.mockImplementation((region: "cn" | "global") =>
      region === "cn"
        ? makeHookResult([
            account("cn-1", "cn-one", true),
            account("cn-2", "cn-two"),
          ])
        : makeHookResult([account("global-1", "global-one", true)]),
    );
  });

  it("claims only accounts from the clicked region and refreshes their quotas", async () => {
    mocks.claimDailyReward.mockResolvedValue({
      status: "claimed",
      points: 10,
      message: "签到成功",
    });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={createTestQueryClient()}>
        <WorkBuddyOAuthSection region="cn" mode="manage" />
        <WorkBuddyOAuthSection region="global" mode="manage" />
      </QueryClientProvider>,
    );

    const cnGroup = screen.getByRole("region", { name: "WorkBuddy" });
    await user.click(
      within(cnGroup).getByRole("button", { name: "一键领取积分" }),
    );

    await waitFor(() =>
      expect(mocks.claimDailyReward).toHaveBeenCalledTimes(2),
    );
    expect(mocks.claimDailyReward).toHaveBeenNthCalledWith(1, "cn", "cn-1");
    expect(mocks.claimDailyReward).toHaveBeenNthCalledWith(2, "cn", "cn-2");
    expect(mocks.claimDailyReward).not.toHaveBeenCalledWith(
      "global",
      "global-1",
    );
    await waitFor(() => expect(mocks.getQuota).toHaveBeenCalledTimes(2));
    expect(mocks.getQuota).toHaveBeenNthCalledWith(1, "cn", "cn-1");
    expect(mocks.getQuota).toHaveBeenNthCalledWith(2, "cn", "cn-2");
  });

  it("shows the claim result on each account row", async () => {
    mocks.claimDailyReward
      .mockResolvedValueOnce({
        status: "claimed",
        points: 10,
        message: "签到成功",
      })
      .mockRejectedValueOnce(new Error("boom"));
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={createTestQueryClient()}>
        <WorkBuddyOAuthSection region="cn" mode="manage" />
      </QueryClientProvider>,
    );

    const cnGroup = screen.getByRole("region", { name: "WorkBuddy" });
    await user.click(
      within(cnGroup).getByRole("button", { name: "一键领取积分" }),
    );

    expect(await within(cnGroup).findByText("已领取 +10 积分")).toBeTruthy();
    expect(await within(cnGroup).findByText("领取失败：boom")).toBeTruthy();
  });

  it("refreshes only the current region when the refresh button is clicked", async () => {
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={createTestQueryClient()}>
        <WorkBuddyOAuthSection region="cn" mode="manage" />
        <WorkBuddyOAuthSection region="global" mode="manage" />
      </QueryClientProvider>,
    );

    const globalGroup = screen.getByRole("region", { name: "WorkBuddy AI" });
    await user.click(
      within(globalGroup).getByRole("button", { name: "一键刷新积分" }),
    );

    await waitFor(() => expect(mocks.getQuota).toHaveBeenCalledTimes(1));
    expect(mocks.getQuota).toHaveBeenCalledWith("global", "global-1");
  });
});
