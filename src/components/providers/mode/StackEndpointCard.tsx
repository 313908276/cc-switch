import { Copy } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { copyText } from "@/lib/clipboard";
import { toast } from "@/lib/toast";
import { cn } from "@/lib/utils";
import type { StackEndpoint } from "@/types/proxy";

interface StackEndpointCardProps {
  endpoint: StackEndpoint;
  /** Claude Desktop 的 Key 是网关令牌（必须与配置一致），其余应用的 Key 本地路由不校验。 */
  gateway?: boolean;
  className?: string;
}

/**
 * 聚合生效后展示客户端实际接入的地址和密钥，带复制按钮，方便核对或配置其他客户端。
 */
export function StackEndpointCard({
  endpoint,
  gateway = false,
  className,
}: StackEndpointCardProps) {
  const { t } = useTranslation();
  const rows = [
    {
      key: "baseUrl",
      label: t("mode.endpoint.baseUrl"),
      value: endpoint.baseUrl,
    },
    { key: "apiKey", label: t("mode.endpoint.apiKey"), value: endpoint.apiKey },
  ];
  const copy = async (value: string, label: string) => {
    try {
      await copyText(value);
      toast.success(t("mode.endpoint.copied", { label }));
    } catch (error) {
      toast.error(t("mode.endpoint.copyFailed", { error: String(error) }));
    }
  };

  return (
    <section
      aria-label={t("mode.endpoint.title")}
      className={cn(
        "rounded-panel border border-border bg-surface px-4 py-3",
        className,
      )}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h3 className="text-body font-medium text-fg-1">
          {t("mode.endpoint.title")}
        </h3>
        <span className="text-caption text-fg-2">
          {t(gateway ? "mode.endpoint.gatewayHint" : "mode.endpoint.hint")}
        </span>
      </div>
      <dl className="mt-2 flex flex-col gap-1.5">
        {rows.map((row) => (
          <div key={row.key} className="flex items-center gap-2">
            <dt className="w-16 shrink-0 text-caption text-fg-2">
              {row.label}
            </dt>
            <dd className="min-w-0 flex-1">
              <code
                className="block truncate rounded-control bg-subtle px-2.5 py-1 font-mono text-caption text-fg-1"
                title={row.value}
              >
                {row.value}
              </code>
            </dd>
            <Button
              variant="ghost"
              size="compact"
              className="shrink-0"
              aria-label={t("mode.endpoint.copy", { label: row.label })}
              onClick={() => void copy(row.value, row.label)}
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              {t("common.copy")}
            </Button>
          </div>
        ))}
      </dl>
    </section>
  );
}
