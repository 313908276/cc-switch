import { describe, expect, it } from "vitest";
import { providerPresets } from "@/config/claudeProviderPresets";
import { codexProviderPresets } from "@/config/codexProviderPresets";
import { AUTH_SECTION_META } from "@/components/settings/auth/authSectionOrder";

describe("WorkBuddy OAuth provider presets", () => {
  it("names the international presets WorkBuddy AI in Claude Code and Codex", () => {
    const claudeGlobal = providerPresets.find(
      (entry) => entry.providerType === "workbuddy_global_oauth",
    );
    const codexGlobal = codexProviderPresets.find(
      (entry) => entry.providerType === "workbuddy_global_oauth",
    );
    expect(claudeGlobal?.name).toBe("WorkBuddy AI");
    expect(codexGlobal?.name).toBe("WorkBuddy AI");
  });

  it("keeps the domestic and international presets isolated", () => {
    const claudeCn = providerPresets.find(
      (entry) => entry.providerType === "workbuddy_cn_oauth",
    );
    const codexCn = codexProviderPresets.find(
      (entry) => entry.providerType === "workbuddy_cn_oauth",
    );
    expect(claudeCn?.name).toBe("WorkBuddy 国内版");
    expect(codexCn?.name).toBe("WorkBuddy 国内版");

    const claudeGlobalEnv = (
      providerPresets.find(
        (entry) => entry.providerType === "workbuddy_global_oauth",
      )!.settingsConfig as { env: Record<string, string> }
    ).env;
    expect(claudeGlobalEnv.ANTHROPIC_BASE_URL).toBe("https://www.workbuddy.ai");
    expect(claudeGlobalEnv.ANTHROPIC_BASE_URL).not.toBe(
      (claudeCn!.settingsConfig as { env: Record<string, string> }).env
        .ANTHROPIC_BASE_URL,
    );
    expect(
      codexProviderPresets.find(
        (entry) => entry.providerType === "workbuddy_global_oauth",
      )!.config,
    ).toContain("https://www.workbuddy.ai");
  });

  it("uses WorkBuddy AI as the auth center section name for the global edition", () => {
    const section = AUTH_SECTION_META.find(
      (entry) => entry.target === "workbuddy_global_oauth",
    );
    expect(section?.name).toBe("WorkBuddy AI");
  });
});
