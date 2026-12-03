import { useEffect, useState } from "react";
import { Award, ExternalLink, Globe, Plus, Save, Trash2, UserCheck } from "lucide-react";
import { ConfirmDialog } from "@/components/shared/ConfirmDialog";
import { SkopraLogo } from "@/components/shared/SkopraLogo";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { useSkopraStore } from "@/store/useSkopraStore";
import type { AuthorConfig, ProfileLink } from "@/types/telemetry";

export function AuthorLicenseSettings() {
  const authorLicense = useSkopraStore((s) => s.authorLicense);
  const config = useSkopraStore((s) => s.config);
  const updateConfig = useSkopraStore((s) => s.updateConfig);
  const fetchAuthorLicense = useSkopraStore((s) => s.fetchAuthorLicense);

  const initialAuthor: AuthorConfig = config?.author ?? {
    name: authorLicense?.authorName ?? "Nithiyarasan",
    email: authorLicense?.email ?? "nithiyarasan@tible.com",
    githubUrl: authorLicense?.githubUrl ?? "https://github.com/nithiyarasanb",
    linkedinUrl: authorLicense?.linkedinUrl ?? null,
    websiteUrl: authorLicense?.websiteUrl ?? null,
    otherProfiles: authorLicense?.otherProfiles ?? [],
  };

  const [draft, setDraft] = useState<AuthorConfig>(initialAuthor);
  const [newLabel, setNewLabel] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [confirmSave, setConfirmSave] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    void fetchAuthorLicense();
  }, [fetchAuthorLicense]);

  useEffect(() => {
    if (config?.author) {
      setDraft(config.author);
    }
  }, [config]);

  const openUrl = (url: string) => {
    const clean = url.trim();
    if (clean.startsWith("https://")) {
      window.open(clean, "_blank", "noopener,noreferrer");
    }
  };

  const addOtherProfile = () => {
    const label = newLabel.trim();
    const url = newUrl.trim();
    if (!label || !url.startsWith("https://")) {
      setFeedback("Profile links require a label and a valid https:// URL.");
      return;
    }
    const next: ProfileLink[] = [...draft.otherProfiles, { label, url }];
    setDraft({ ...draft, otherProfiles: next });
    setNewLabel("");
    setNewUrl("");
    setFeedback(null);
  };

  const saveAuthor = async () => {
    if (!config) return;
    setConfirmSave(false);
    setFeedback(null);
    const cleaned: AuthorConfig = {
      ...draft,
      linkedinUrl: draft.linkedinUrl?.trim() ? draft.linkedinUrl.trim() : null,
      websiteUrl: draft.websiteUrl?.trim() ? draft.websiteUrl.trim() : null,
    };
    try {
      await updateConfig({ ...config, author: cleaned }, true);
      await fetchAuthorLicense();
      setFeedback("Author & profile links saved cleanly to ~/.config/skopra/config.toml.");
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  const licenseId = authorLicense?.licenseId ?? "Apache-2.0";
  const licenseName = authorLicense?.licenseName ?? "Apache License, Version 2.0";
  const copyright = authorLicense?.copyrightNotice ?? "Copyright 2026 Nithiyarasan";
  const repositoryUrl = authorLicense?.repositoryUrl ?? "https://github.com/nithiyarasanb/skopra";

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-12" data-testid="author-license-section">
      {/* Author Category & Profile Links */}
      <Card className="xl:col-span-7">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <UserCheck className="h-3.5 w-3.5 text-[var(--accent)]" />
            <span>Author &amp; Profile Links</span>
          </CardTitle>
          <StatusBadge level="info" label="Nithiyarasan" />
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          {feedback && (
            <div className="rounded border border-[var(--accent)] bg-[var(--accent-soft)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
              {feedback}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Author Name</label>
              <Input
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                aria-label="Author name"
              />
            </div>
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Contact Email</label>
              <Input
                value={draft.email}
                onChange={(e) => setDraft({ ...draft, email: e.target.value })}
                aria-label="Author email"
              />
            </div>
          </div>

          <div className="space-y-2">
            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">GitHub Profile</label>
              <div className="flex gap-2">
                <Input
                  value={draft.githubUrl}
                  onChange={(e) => setDraft({ ...draft, githubUrl: e.target.value })}
                  className="font-mono text-[11px]"
                  aria-label="GitHub URL"
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => openUrl(draft.githubUrl)}
                  disabled={!draft.githubUrl.startsWith("https://")}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Open
                </Button>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">LinkedIn Profile URL</label>
              <div className="flex gap-2">
                <Input
                  value={draft.linkedinUrl ?? ""}
                  onChange={(e) =>
                    setDraft({ ...draft, linkedinUrl: e.target.value || null })
                  }
                  placeholder="https://www.linkedin.com/in/your-handle"
                  className="font-mono text-[11px]"
                  aria-label="LinkedIn URL"
                  data-testid="author-linkedin-input"
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => draft.linkedinUrl && openUrl(draft.linkedinUrl)}
                  disabled={!draft.linkedinUrl?.startsWith("https://")}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Open
                </Button>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[var(--text-secondary)]">Website / Portfolio</label>
              <div className="flex gap-2">
                <Input
                  value={draft.websiteUrl ?? ""}
                  onChange={(e) =>
                    setDraft({ ...draft, websiteUrl: e.target.value || null })
                  }
                  placeholder="https://your-site.example"
                  className="font-mono text-[11px]"
                  aria-label="Website URL"
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => draft.websiteUrl && openUrl(draft.websiteUrl)}
                  disabled={!draft.websiteUrl?.startsWith("https://")}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Open
                </Button>
              </div>
            </div>
          </div>

          <div className="space-y-2 border-t border-[var(--border)] pt-2.5">
            <div className="font-medium text-[var(--text-primary)]">
              Other Social &amp; Developer Profiles ({draft.otherProfiles.length})
            </div>
            {draft.otherProfiles.map((prof, idx) => (
              <div
                key={`${prof.label}-${idx}`}
                className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1.5"
              >
                <div className="min-w-0 truncate">
                  <span className="font-semibold text-[var(--text-primary)]">{prof.label}: </span>
                  <span className="font-mono text-[11px] text-[var(--accent)]">{prof.url}</span>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <Button size="sm" variant="ghost" onClick={() => openUrl(prof.url)}>
                    <ExternalLink className="h-3 w-3" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      setDraft({
                        ...draft,
                        otherProfiles: draft.otherProfiles.filter((_, i) => i !== idx),
                      })
                    }
                    aria-label={`Remove ${prof.label}`}
                  >
                    <Trash2 className="h-3 w-3 text-[var(--crit)]" />
                  </Button>
                </div>
              </div>
            ))}

            <div className="flex flex-wrap gap-2">
              <Input
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                placeholder="Label (e.g. X / DockerHub / Medium)"
                className="w-48 text-xs"
                aria-label="Other profile label"
              />
              <Input
                value={newUrl}
                onChange={(e) => setNewUrl(e.target.value)}
                placeholder="https://..."
                className="flex-1 min-w-[180px] font-mono text-[11px]"
                aria-label="Other profile URL"
              />
              <Button size="sm" variant="outline" onClick={addOtherProfile}>
                <Plus className="h-3.5 w-3.5" />
                Add Profile
              </Button>
            </div>
          </div>

          <div className="flex justify-end pt-1">
            <Button
              size="sm"
              variant="signal"
              disabled={!config}
              onClick={() => setConfirmSave(true)}
              data-testid="save-author-profiles-btn"
            >
              <Save className="h-3.5 w-3.5" />
              Save Author Profiles
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Registered License Card */}
      <Card className="xl:col-span-5">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Award className="h-3.5 w-3.5 text-[var(--ok)]" />
            <span>Registered License &amp; Identity</span>
          </CardTitle>
          <StatusBadge level="ok" label={licenseId} />
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-4 flex items-center justify-between gap-3">
            <SkopraLogo variant="wordmark" />
            <StatusBadge level="info" label="v0.1.0" />
          </div>

          <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] divide-y divide-[var(--border)]">
            <div className="flex justify-between gap-2 px-3 py-2">
              <span className="text-[var(--text-secondary)]">Product</span>
              <span className="font-semibold text-[var(--text-primary)]">Skopra</span>
            </div>
            <div className="flex justify-between gap-2 px-3 py-2">
              <span className="text-[var(--text-secondary)]">Author</span>
              <span className="font-semibold text-[var(--text-primary)]">{draft.name}</span>
            </div>
            <div className="flex justify-between gap-2 px-3 py-2">
              <span className="text-[var(--text-secondary)]">Registered License</span>
              <span className="font-mono text-[var(--ok)]">{licenseName}</span>
            </div>
            <div className="flex justify-between gap-2 px-3 py-2">
              <span className="text-[var(--text-secondary)]">SPDX Identifier</span>
              <span className="font-mono text-[var(--text-primary)]">{licenseId}</span>
            </div>
            <div className="flex justify-between gap-2 px-3 py-2">
              <span className="text-[var(--text-secondary)]">Copyright</span>
              <span className="font-mono text-[var(--text-primary)]">{copyright}</span>
            </div>
          </div>

          <Button
            size="sm"
            variant="outline"
            className="w-full"
            onClick={() => openUrl(repositoryUrl)}
          >
            <Globe className="h-3.5 w-3.5" />
            {repositoryUrl}
            <ExternalLink className="h-3.5 w-3.5 ml-auto" />
          </Button>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmSave}
        onOpenChange={setConfirmSave}
        title="Confirm Author Profile Save"
        description="Save updated Author & Profile URLs into ~/.config/skopra/config.toml?"
        confirmLabel="Save Profiles"
        onConfirm={() => void saveAuthor()}
      />
    </div>
  );
}
