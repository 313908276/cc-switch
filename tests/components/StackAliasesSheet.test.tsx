import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { StackAliasesSheet } from "@/components/providers/mode/StackAliasesSheet";
import type { StackAliasesView } from "@/types/proxy";

const state = vi.hoisted(() => ({
  data: null as StackAliasesView | null,
  mutate: vi.fn(),
}));

vi.mock("@/lib/query/proxy", () => ({
  useStackModelAliases: () => ({ data: state.data, isLoading: false }),
  useSetStackModelAliases: () => ({ mutate: state.mutate, isPending: false }),
}));

const candidate = (
  providerId: string,
  providerName: string,
  model: string,
) => ({
  providerId,
  providerName,
  providerKey: providerId,
  model,
  displayName: model,
});

function renderSheet() {
  return render(<StackAliasesSheet open onOpenChange={vi.fn()} app="codex" />);
}

describe("StackAliasesSheet", () => {
  it("初始渲染时，已配置好的统一模型名先折叠成一行", () => {
    state.data = {
      aliases: [
        {
          name: "gpt-mix",
          members: [
            { providerId: "subscription", model: "gpt-6-sol" },
            { providerId: "newapi", model: "gpt-6.3-astra" },
          ],
        },
      ],
      candidates: [
        candidate("subscription", "ChatGPT 订阅号", "gpt-6-sol"),
        candidate("newapi", "43newapi", "gpt-6.3-astra"),
      ],
    };
    renderSheet();

    // 折叠态：只显示名称和来源数量，不展开名称输入、来源 chips 和选择按钮。
    expect(screen.getByText("gpt-mix")).toBeInTheDocument();
    expect(screen.getByText("2 个来源")).toBeInTheDocument();
    expect(
      screen.queryByPlaceholderText("统一名称，例如 A"),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("选择来源模型")).not.toBeInTheDocument();
    const expand = screen.getByRole("button", { name: "展开统一模型名" });
    expect(expand).toHaveAttribute("aria-expanded", "false");

    // 展开后可以看到并编辑配置。
    fireEvent.click(expand);
    expect(screen.getByPlaceholderText("统一名称，例如 A")).toHaveValue(
      "gpt-mix",
    );
    expect(screen.getByText("ChatGPT 订阅号 · gpt-6-sol")).toBeInTheDocument();
    expect(screen.getByText("43newapi · gpt-6.3-astra")).toBeInTheDocument();
    expect(screen.getByText("选择来源模型")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "收起统一模型名" }),
    ).toHaveAttribute("aria-expanded", "true");

    // 收起后回到折叠行，展开内容不再占位。
    fireEvent.click(screen.getByRole("button", { name: "收起统一模型名" }));
    expect(
      screen.queryByPlaceholderText("统一名称，例如 A"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("ChatGPT 订阅号 · gpt-6-sol"),
    ).not.toBeInTheDocument();
    expect(screen.getByText("gpt-mix")).toBeInTheDocument();
  });

  it("新增的统一模型名默认展开，可以直接填名称、选来源并保存", () => {
    state.data = {
      aliases: [],
      candidates: [candidate("newapi", "43newapi", "gpt-6.3-astra")],
    };
    renderSheet();

    fireEvent.click(screen.getByText("添加统一模型名"));
    const input = screen.getByPlaceholderText("统一名称，例如 A");
    expect(input).toHaveValue("");
    expect(screen.getByText("还没有选择来源模型")).toBeInTheDocument();
    expect(screen.getByText("选择来源模型")).toBeInTheDocument();

    fireEvent.change(input, { target: { value: "my-alias" } });
    fireEvent.click(screen.getByText("gpt-6.3-astra"));
    fireEvent.click(screen.getByText("保存"));

    expect(state.mutate).toHaveBeenCalledWith(
      {
        appType: "codex",
        aliases: [
          {
            name: "my-alias",
            members: [{ providerId: "newapi", model: "gpt-6.3-astra" }],
          },
        ],
      },
      expect.objectContaining({ onSuccess: expect.any(Function) }),
    );
  });
});
