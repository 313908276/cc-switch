import { useManagedAuth } from "./useManagedAuth";

/** WorkBuddy 国内版 / 国际版 OAuth 认证 Hook（浏览器授权页 + 自动回跳）。 */
export function useWorkBuddyOauth(region: "cn" | "global") {
  return useManagedAuth(
    region === "cn" ? "workbuddy_cn_oauth" : "workbuddy_global_oauth",
  );
}
