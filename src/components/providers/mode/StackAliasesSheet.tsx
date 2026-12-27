import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  ChevronDown,
  ChevronRight,
  Loader2,
  Plus,
  Trash2,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { APP_DISPLAY_NAME } from "@/components/shell/AppGlyph";
import {
  useSetStackModelAliases,
  useStackModelAliases,
} from "@/lib/query/proxy";
import type {
  StackAliasCandidate,
  StackAliasMember,
  StackModelAlias,
} from "@/types/proxy";

interface DraftAlias {
  id: number;
  name: string;
  members: StackAliasMember[];
  /** 已配置好的默认折叠成一行，新增或没配全的展开编辑。 */
  expanded: boolean;
}

let nextDraftId = 0;

const memberKey = (member: StackAliasMember) =>
  `${member.providerId}\u0000${member.model}`;

function toDraft(aliases: StackModelAlias[]): DraftAlias[] {
  return aliases.map((alias) => ({
    id: ++nextDraftId,
    name: alias.name,
    members: alias.members.map((member) => ({ ...member })),
    expanded: alias.members.length === 0 || alias.name.trim().length === 0,
  }));
}

interface StackAliasesSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  app: "claude" | "codex";
}

/**
 * 聚合模式「统一模型名」：把多个供应商的模型合并成一个对外的模型名，客户端只看到统一名，
 * 请求按成员轮流分流。列出聚合名单里所有供应商的模型供勾选。
 */
export function StackAliasesSheet({
  open,
  onOpenChange,
  app,
}: StackAliasesSheetProps) {
  const { t } = useTranslation();
  const viewQuery = useStackModelAliases(app, open);
  const save = useSetStackModelAliases();
  const [draft, setDraft] = useState<DraftAlias[]>([]);
  const [pickerFor, setPickerFor] = useState<number | null>(null);

  const candidates = viewQuery.data?.candidates ?? [];
  const groupedCandidates = useMemo(() => {
    const groups: Array<{
      providerId: string;
      providerName: string;
      items: StackAliasCandidate[];
    }> = [];
    for (const candidate of candidates) {
      let group = groups.find(
        (item) => item.providerId === candidate.providerId,
      );
      if (!group) {
        group = {
          providerId: candidate.providerId,
          providerName: candidate.providerName,
          items: [],
        };
        groups.push(group);
      }
      group.items.push(candidate);
    }
    return groups;
  }, [candidates]);

  // 每次打开（或服务端数据刷新）时从已保存的配置起稿。
  useEffect(() => {
    if (open) setDraft(toDraft(viewQuery.data?.aliases ?? []));
  }, [open, viewQuery.data]);

  const updateAlias = (id: number, patch: Partial<DraftAlias>) =>
    setDraft((current) =>
      current.map((alias) =>
        alias.id === id ? { ...alias, ...patch } : alias,
      ),
    );

  const toggleExpanded = (alias: DraftAlias) => {
    const expanded = !alias.expanded;
    updateAlias(alias.id, { expanded });
    if (!expanded && pickerFor === alias.id) setPickerFor(null);
  };

  const toggleMember = (
    alias: DraftAlias,
    candidate: StackAliasCandidate,
    checked: boolean,
  ) => {
    const key = memberKey({
      providerId: candidate.providerId,
      model: candidate.model,
    });
    updateAlias(alias.id, {
      members: checked
        ? [
            ...alias.members,
            { providerId: candidate.providerId, model: candidate.model },
          ]
        : alias.members.filter((member) => memberKey(member) !== key),
    });
  };

  const addAlias = () => {
    const id = ++nextDraftId;
    setDraft((current) => [
      ...current,
      { id, name: "", members: [], expanded: true },
    ]);
    setPickerFor(id);
  };

  const removeAlias = (id: number) => {
    setDraft((current) => current.filter((alias) => alias.id !== id));
    if (pickerFor === id) setPickerFor(null);
  };

  const submit = () => {
    const aliases: StackModelAlias[] = draft.map((alias) => ({
      name: alias.name.trim(),
      members: alias.members,
    }));
    save.mutate(
      { appType: app, aliases },
      { onSuccess: () => onOpenChange(false) },
    );
  };

  const candidateLabel = (candidate: StackAliasCandidate) =>
    candidate.displayName === candidate.model
      ? candidate.model
      : `${candidate.displayName}（${candidate.model}）`;

  const providerNameOf = (providerId: string) =>
    groupedCandidates.find((group) => group.providerId === providerId)
      ?.providerName ?? providerId;

  const modelOf = (member: StackAliasMember) =>
    candidates.find(
      (candidate) =>
        candidate.providerId === member.providerId &&
        candidate.model === member.model,
    )?.model ?? member.model;

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent width={520} closeLabel={t("common.close")}>
        <SheetHeader>
          <SheetTitle>
            {t("mode.stackAliases.title", { defaultValue: "统一模型名" })}
          </SheetTitle>
          <SheetDescription>{APP_DISPLAY_NAME[app]}</SheetDescription>
        </SheetHeader>
        <SheetBody className="space-y-3">
          <p className="text-caption leading-relaxed text-fg-2">
            {t("mode.stackAliases.description", {
              defaultValue:
                "把多个供应商的模型合并成一个对外的模型名：被选中的成员模型从模型列表里隐藏，只显示统一名；Agent 调用统一名时按成员轮流分流。",
            })}
          </p>

          {viewQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-6 text-xs text-fg-3">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            </div>
          ) : candidates.length === 0 ? (
            <p className="rounded-control bg-subtle px-3 py-2 text-caption text-fg-2">
              {t("mode.stackAliases.noCandidates", {
                defaultValue:
                  "聚合名单里还没有配置了模型的供应商。先把供应商加入聚合名单后再回来设置统一模型名。",
              })}
            </p>
          ) : (
            <>
              {draft.map((alias) => {
                const selectedKeys = new Set(alias.members.map(memberKey));
                const pickerOpen = pickerFor === alias.id;
                const expandLabel = alias.expanded
                  ? t("mode.stackAliases.collapse", {
                      defaultValue: "收起统一模型名",
                    })
                  : t("mode.stackAliases.expand", {
                      defaultValue: "展开统一模型名",
                    });
                return (
                  <div
                    key={alias.id}
                    className="rounded-control border border-border p-3"
                  >
                    <div className="flex items-center gap-2">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 shrink-0 text-fg-3 hover:text-fg-1"
                        aria-label={expandLabel}
                        aria-expanded={alias.expanded}
                        onClick={() => toggleExpanded(alias)}
                      >
                        {alias.expanded ? (
                          <ChevronDown className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" />
                        )}
                      </Button>
                      {alias.expanded ? (
                        <Input
                          value={alias.name}
                          onChange={(event) =>
                            updateAlias(alias.id, { name: event.target.value })
                          }
                          placeholder={t("mode.stackAliases.namePlaceholder", {
                            defaultValue: "统一名称，例如 A",
                          })}
                          aria-label={t("mode.stackAliases.nameLabel", {
                            defaultValue: "统一模型名",
                          })}
                          className="h-8 flex-1 font-mono text-xs"
                        />
                      ) : (
                        <button
                          type="button"
                          className="min-w-0 flex-1 truncate text-left font-mono text-xs text-fg-1"
                          title={alias.name}
                          onClick={() => toggleExpanded(alias)}
                        >
                          {alias.name.trim() ||
                            t("mode.stackAliases.namePlaceholder", {
                              defaultValue: "统一名称，例如 A",
                            })}
                        </button>
                      )}
                      {!alias.expanded && (
                        <span className="shrink-0 text-caption text-fg-3">
                          {t("mode.stackAliases.sourcesCount", {
                            count: alias.members.length,
                            defaultValue: "{{count}} 个来源",
                          })}
                        </span>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="h-8 w-8 shrink-0 text-fg-3 hover:text-danger-text"
                        aria-label={t("mode.stackAliases.removeAlias", {
                          defaultValue: "删除统一模型名",
                        })}
                        onClick={() => removeAlias(alias.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>

                    {alias.expanded && (
                      <div className="mt-2 space-y-2">
                        <div className="flex flex-wrap gap-1.5">
                          {alias.members.length === 0 ? (
                            <span className="text-caption text-fg-3">
                              {t("mode.stackAliases.noMembers", {
                                defaultValue: "还没有选择来源模型",
                              })}
                            </span>
                          ) : (
                            alias.members.map((member) => (
                              <span
                                key={memberKey(member)}
                                className="inline-flex max-w-full items-center gap-1 rounded bg-subtle px-1.5 py-0.5 text-caption text-fg-2"
                              >
                                <span
                                  className="max-w-[260px] truncate"
                                  title={`${providerNameOf(member.providerId)} · ${member.model}`}
                                >
                                  {providerNameOf(member.providerId)} ·{" "}
                                  {modelOf(member)}
                                </span>
                                <button
                                  type="button"
                                  className="shrink-0 text-fg-3 hover:text-fg-1"
                                  aria-label={t(
                                    "mode.stackAliases.removeMember",
                                    {
                                      defaultValue: "移除来源模型",
                                    },
                                  )}
                                  onClick={() =>
                                    updateAlias(alias.id, {
                                      members: alias.members.filter(
                                        (item) =>
                                          memberKey(item) !== memberKey(member),
                                      ),
                                    })
                                  }
                                >
                                  <X className="h-3 w-3" />
                                </button>
                              </span>
                            ))
                          )}
                        </div>

                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-7 gap-1 text-xs"
                          onClick={() =>
                            setPickerFor(pickerOpen ? null : alias.id)
                          }
                        >
                          <Plus className="h-3.5 w-3.5" />
                          {t("mode.stackAliases.pickMembers", {
                            defaultValue: "选择来源模型",
                          })}
                        </Button>

                        {pickerOpen && (
                          <div className="max-h-56 space-y-2 overflow-y-auto rounded border border-border p-2">
                            {groupedCandidates.map((group) => (
                              <div key={group.providerId} className="space-y-1">
                                <div className="text-caption font-semibold text-fg-2">
                                  {group.providerName}
                                </div>
                                {group.items.map((candidate) => {
                                  const key = memberKey({
                                    providerId: candidate.providerId,
                                    model: candidate.model,
                                  });
                                  return (
                                    <label
                                      key={key}
                                      className="flex cursor-pointer items-center gap-2 rounded px-1 py-0.5 text-xs text-fg-1 hover:bg-subtle"
                                    >
                                      <Checkbox
                                        checked={selectedKeys.has(key)}
                                        onCheckedChange={(checked) =>
                                          toggleMember(
                                            alias,
                                            candidate,
                                            checked === true,
                                          )
                                        }
                                      />
                                      <span className="min-w-0 truncate">
                                        {candidateLabel(candidate)}
                                      </span>
                                    </label>
                                  );
                                })}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}

              <Button
                type="button"
                variant="outline"
                size="sm"
                className="w-full"
                onClick={addAlias}
              >
                <Plus className="h-3.5 w-3.5" />
                {t("mode.stackAliases.add", {
                  defaultValue: "添加统一模型名",
                })}
              </Button>
            </>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-border pt-3">
            <Button
              type="button"
              variant="ghost"
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel", { defaultValue: "取消" })}
            </Button>
            <Button
              type="button"
              disabled={
                viewQuery.isLoading || save.isPending || candidates.length === 0
              }
              onClick={submit}
            >
              {save.isPending && (
                <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />
              )}
              {t("common.save", { defaultValue: "保存" })}
            </Button>
          </div>
        </SheetBody>
      </SheetContent>
    </Sheet>
  );
}
