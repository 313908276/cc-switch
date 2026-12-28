import type { ReactElement } from "react";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { RaccoonAccountSection } from "@/components/settings/auth/RaccoonAccountSection";

const mocks = vi.hoisted(() => ({
  useManagedAuth: vi.fn(),
  liveState: vi.fn(),
  importCurrent: vi.fn(),
  prepareNewLogin: vi.fn(),
  openApp: vi.fn(),
  setDefault: vi.fn(),
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
  toastWarning: vi.fn(),
  toastInfo: vi.fn(),
}));

vi.mock("@/lib/toast", () => ({
  toast: {
    success: mocks.toastSuccess,
    error: mocks.toastError,
    warning: mocks.toastWarning,
    info: mocks.toastInfo,
  },
}));

vi.mock("@/components/providers/forms/hooks/useManagedAuth", () => ({
  useManagedAuth: mocks.useManagedAuth,
}));
vi.mock("@/components/providers/forms/hooks/useManagedAccountUsers", () => ({
  useManagedAccountUsers: () => () => [],
}));
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      raccoonAccountLiveState: mocks.liveState,
      raccoonAccountImportCurrent: mocks.importCurrent,
      raccoonAccountPrepareNewLogin: mocks.prepareNewLogin,
      raccoonAccountOpenApp: mocks.openApp,
      authSetDefaultAccount: mocks.setDefault,
    },
  };
});

const renderWithClient = (ui: ReactElement) =>
  render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: {
            queries: { retry: false },
            mutations: { retry: false },
          },
        })
      }
    >
      {ui}
    </QueryClientProvider>,
  );

const baseAuth = () => ({
  accounts: [] as unknown[],
  defaultAccountId: null as string | null,
  isStatusSuccess: true,
  isStatusError: false,
  isRemovingAccount: false,
  removeAccount: vi.fn(),
  logout: vi.fn(),
  refetchStatus: vi.fn(),
});

const account = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  provider: "raccoon_account",
  login: id,
  avatar_url: null,
  authenticated_at: 0,
  is_default: false,
  github_domain: "xiaohuanxiong.com",
  requires_reauth: false,
  ...extra,
});

const live = (patch: Record<string, unknown> = {}) => ({
  installed: true,
  running: false,
  signedIn: true,
  recognized: true,
  imported: true,
  ...patch,
});

describe("RaccoonAccountSection", () => {
  beforeEach(() => {
    for (const [key, mock] of Object.entries(mocks)) {
      if (key !== "useManagedAuth" && typeof mock === "function")
        mock.mockReset();
    }
    mocks.useManagedAuth.mockReset();
    mocks.liveState.mockImplementation(async () => live());
    mocks.openApp.mockResolvedValue(undefined);
  });

  it("lists the saved sign-ins and marks the one the client uses", async () => {
    const auth = baseAuth();
    auth.accounts = [
      account("acc-1", { login: "Zoey", authenticated_at: 1_700_000_000 }),
      account("acc-2", { login: "用户8288" }),
    ];
    auth.defaultAccountId = "acc-1";
    mocks.useManagedAuth.mockReturnValue(auth);
    renderWithClient(<RaccoonAccountSection />);

    expect(mocks.useManagedAuth).toHaveBeenCalledWith("raccoon_account");
    expect(
      screen.getByRole("region", { name: "小浣熊客户端" }),
    ).toBeInTheDocument();

    const current = screen.getByText("Zoey").parentElement!;
    expect(within(current).getByText("小浣熊客户端在用")).toBeInTheDocument();
    expect(
      screen.getByText(
        "快照只在这台电脑上有效（登录凭据绑定本机），不会随云同步，换电脑后需要重新收录。",
      ),
    ).toBeInTheDocument();

    // 在用的号 ⋯ 里没有切换项（已经在用），只有重新登录和删除
    await userEvent.click(
      screen.getByRole("button", { name: "Zoey 的更多操作" }),
    );
    expect(
      await screen.findByRole("menuitem", { name: /删除/ }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("menuitem", { name: "重新登录" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("menuitem", { name: /切换/ }),
    ).not.toBeInTheDocument();
    expect(mocks.setDefault).not.toHaveBeenCalled();
  });

  it("switches the client to another account from its menu", async () => {
    const auth = baseAuth();
    auth.accounts = [account("acc-1"), account("acc-2")];
    auth.defaultAccountId = "acc-1";
    mocks.useManagedAuth.mockReturnValue(auth);
    mocks.setDefault.mockResolvedValue(undefined);
    renderWithClient(<RaccoonAccountSection />);

    await userEvent.click(
      screen.getByRole("button", { name: "acc-2 的更多操作" }),
    );
    await userEvent.click(
      await screen.findByRole("menuitem", {
        name: "切换小浣熊客户端到这个账号",
      }),
    );

    await waitFor(() =>
      expect(mocks.setDefault).toHaveBeenCalledWith("raccoon_account", "acc-2"),
    );
    expect(mocks.toastSuccess).toHaveBeenCalledWith(
      expect.stringContaining("已切换到「acc-2」"),
      expect.objectContaining({
        action: expect.objectContaining({ label: "打开 小浣熊客户端" }),
      }),
    );
  });

  it("asks to quit the client before switching while it runs", async () => {
    const auth = baseAuth();
    auth.accounts = [account("acc-1"), account("acc-2")];
    auth.defaultAccountId = "acc-1";
    mocks.useManagedAuth.mockReturnValue(auth);
    mocks.liveState.mockResolvedValue(live({ running: true }));
    renderWithClient(<RaccoonAccountSection />);

    await userEvent.click(
      screen.getByRole("button", { name: "acc-2 的更多操作" }),
    );
    await userEvent.click(
      await screen.findByRole("menuitem", {
        name: "切换小浣熊客户端到这个账号",
      }),
    );

    await waitFor(() =>
      expect(mocks.toastError).toHaveBeenCalledWith(
        "请先退出 小浣熊客户端 再切换账号",
        expect.objectContaining({
          description: expect.stringContaining("完全退出"),
        }),
      ),
    );
    expect(mocks.setDefault).not.toHaveBeenCalled();
  });

  it("imports the current sign-in from the header Add account", async () => {
    mocks.useManagedAuth.mockReturnValue(baseAuth());
    mocks.importCurrent.mockResolvedValue({
      account: account("acc-1"),
      created: true,
    });
    renderWithClient(<RaccoonAccountSection />);

    await userEvent.click(screen.getByRole("button", { name: /添加账号/ }));
    await waitFor(() => expect(mocks.importCurrent).toHaveBeenCalledOnce());
    await waitFor(() =>
      expect(mocks.toastSuccess).toHaveBeenCalledWith(
        "已添加 小浣熊客户端 账号。",
      ),
    );
  });

  it("explains how to add another account when the current one is known", async () => {
    const auth = baseAuth();
    auth.accounts = [account("acc-1")];
    auth.defaultAccountId = "acc-1";
    mocks.useManagedAuth.mockReturnValue(auth);
    mocks.importCurrent.mockResolvedValue({
      account: account("acc-1"),
      created: false,
    });
    mocks.prepareNewLogin.mockResolvedValue(account("acc-1"));
    renderWithClient(<RaccoonAccountSection />);

    await userEvent.click(screen.getByRole("button", { name: /添加账号/ }));
    expect(
      await screen.findByText("当前登录的账号已在列表里（快照已更新）"),
    ).toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("button", { name: "登录另一个账号" }),
    );
    await waitFor(() => expect(mocks.prepareNewLogin).toHaveBeenCalledOnce());
    expect(mocks.prepareNewLogin).toHaveBeenCalledWith();
    await waitFor(() => expect(mocks.openApp).toHaveBeenCalledOnce());
  });

  it("offers to open the client when it isn't signed in", async () => {
    mocks.useManagedAuth.mockReturnValue(baseAuth());
    mocks.liveState.mockResolvedValue(live({ signedIn: false }));
    mocks.importCurrent.mockRejectedValue(new Error("not signed in"));
    renderWithClient(<RaccoonAccountSection />);

    await userEvent.click(screen.getByRole("button", { name: /添加账号/ }));
    expect(
      await screen.findByText("小浣熊客户端 当前没有登录"),
    ).toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("button", { name: "打开 小浣熊客户端" }),
    );
    expect(mocks.openApp).toHaveBeenCalledOnce();
  });

  it("warns while the client is running and offers to collect an uncollected sign-in", async () => {
    const auth = baseAuth();
    auth.accounts = [account("acc-1")];
    mocks.useManagedAuth.mockReturnValue(auth);
    mocks.liveState.mockResolvedValue(
      live({ running: true, imported: false, uncollectedLogin: "Carol" }),
    );
    mocks.importCurrent.mockResolvedValue({
      account: account("acc-2", { login: "Carol" }),
      created: true,
    });
    renderWithClient(<RaccoonAccountSection />);

    expect(
      await screen.findByText("小浣熊客户端 正在运行"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("小浣熊客户端 当前登着 Carol，还没收录到这里。"),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "收录" }));
    await waitFor(() => expect(mocks.importCurrent).toHaveBeenCalledOnce());
  });

  it("shows a warning when the client is not detected", async () => {
    mocks.useManagedAuth.mockReturnValue(baseAuth());
    mocks.liveState.mockResolvedValue(
      live({
        installed: false,
        signedIn: false,
        recognized: false,
        imported: false,
      }),
    );
    renderWithClient(<RaccoonAccountSection />);

    expect(
      await screen.findByText("未检测到 小浣熊客户端"),
    ).toBeInTheDocument();
  });

  describe("sign in again", () => {
    it("shows the inline button only on expired accounts and starts a new login for it", async () => {
      const auth = baseAuth();
      auth.accounts = [
        account("acc-1", { login: "Alice", requires_reauth: true }),
        account("acc-2"),
      ];
      auth.defaultAccountId = "acc-2";
      mocks.useManagedAuth.mockReturnValue(auth);
      mocks.prepareNewLogin.mockResolvedValue(account("acc-2"));
      renderWithClient(<RaccoonAccountSection />);

      expect(
        screen.getByText(
          "登录已过期，点「重新登录」后在 小浣熊客户端 里登录这个号",
        ),
      ).toBeInTheDocument();
      const buttons = screen.getAllByRole("button", { name: "重新登录" });
      expect(buttons).toHaveLength(1);
      await userEvent.click(buttons[0]);

      await waitFor(() =>
        expect(mocks.prepareNewLogin).toHaveBeenCalledWith("acc-1"),
      );
      await waitFor(() => expect(mocks.openApp).toHaveBeenCalledOnce());
      expect(mocks.toastSuccess).toHaveBeenCalledWith(
        expect.stringContaining("请登录 Alice"),
      );
    });

    it("offers sign in again in every account's menu", async () => {
      const auth = baseAuth();
      auth.accounts = [account("acc-1"), account("acc-2")];
      auth.defaultAccountId = "acc-1";
      mocks.useManagedAuth.mockReturnValue(auth);
      mocks.prepareNewLogin.mockResolvedValue(account("acc-1"));
      renderWithClient(<RaccoonAccountSection />);

      expect(
        screen.queryByRole("button", { name: "重新登录" }),
      ).not.toBeInTheDocument();
      await userEvent.click(
        screen.getByRole("button", { name: "acc-1 的更多操作" }),
      );
      await userEvent.click(
        await screen.findByRole("menuitem", { name: "重新登录" }),
      );
      await waitFor(() =>
        expect(mocks.prepareNewLogin).toHaveBeenCalledWith("acc-1"),
      );
      await waitFor(() => expect(mocks.openApp).toHaveBeenCalledOnce());
    });

    it("explains signing in again inside the client while it runs", async () => {
      const auth = baseAuth();
      auth.accounts = [
        account("acc-1", { login: "Alice", requires_reauth: true }),
      ];
      mocks.useManagedAuth.mockReturnValue(auth);
      mocks.liveState.mockResolvedValue(live({ running: true }));
      mocks.prepareNewLogin.mockRejectedValue(
        new Error("raccoon client is running"),
      );
      renderWithClient(<RaccoonAccountSection />);

      await userEvent.click(screen.getByRole("button", { name: "重新登录" }));
      await waitFor(() =>
        expect(mocks.toastError).toHaveBeenCalledWith(
          "小浣熊客户端 正在运行，没法让它停在登录页",
          expect.objectContaining({
            description: expect.stringContaining("重新登录 Alice"),
          }),
        ),
      );
      expect(mocks.openApp).not.toHaveBeenCalled();
    });

    it("reports when the same account signed in again and its snapshot was replaced", async () => {
      const auth = baseAuth();
      auth.accounts = [account("acc-1", { login: "Alice" })];
      mocks.useManagedAuth.mockReturnValue(auth);
      const outcome = {
        id: 301,
        targetId: "acc-1",
        targetLogin: "Alice",
        accountId: "acc-1",
        login: "Alice",
        sameAccount: true,
        created: false,
      };
      mocks.liveState.mockResolvedValue({ ...live(), reauth: outcome });
      renderWithClient(<RaccoonAccountSection />);

      await waitFor(() =>
        expect(mocks.toastSuccess).toHaveBeenCalledWith("Alice 已重新登录。"),
      );
      expect(auth.refetchStatus).toHaveBeenCalled();
      expect(mocks.toastWarning).not.toHaveBeenCalled();
    });

    it("says a different account was added when the sign-in isn't the original one", async () => {
      const auth = baseAuth();
      auth.accounts = [account("acc-1", { login: "Alice" }), account("acc-3")];
      mocks.useManagedAuth.mockReturnValue(auth);
      mocks.liveState.mockResolvedValue({
        ...live(),
        reauth: {
          id: 302,
          targetId: "acc-1",
          targetLogin: "Alice",
          accountId: "acc-3",
          login: "acc-3",
          sameAccount: false,
          created: true,
        },
      });
      renderWithClient(<RaccoonAccountSection />);

      await waitFor(() =>
        expect(mocks.toastWarning).toHaveBeenCalledWith(
          "登录的不是 Alice，已把 acc-3 作为新账号收录。",
        ),
      );
      expect(mocks.toastSuccess).not.toHaveBeenCalled();
    });
  });
});
