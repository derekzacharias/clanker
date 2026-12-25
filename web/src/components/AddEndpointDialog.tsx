import { KeyRound, Loader2, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { formatDate } from "../lib/format";
import { Modal } from "./ui/Dialog";
import { Button } from "./ui/Button";
import { Banner, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Field, Input } from "./ui/Field";
import { CopyButton } from "./ui/CopyButton";
import { Collapsible } from "./ui/Collapsible";

type Minted = {
  token: string;
  expires: string;
  warning?: string;
  commands: Record<string, string>;
};

function CommandBlock({ title, command }: { title: string; command: string }) {
  if (!command) return null;
  return (
    <div className="rounded-md border border-border">
      <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
        <span className="text-xs font-semibold">{title}</span>
        <CopyButton value={command} label={`Copy ${title} install command`} />
      </div>
      <pre tabIndex={0} className="scroll-x m-0 rounded-none border-0 p-3 text-[0.6875rem] leading-relaxed">
        <code>{command}</code>
      </pre>
    </div>
  );
}

export function AddEndpointDialog({
  open,
  onOpenChange,
  canAdmin,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  canAdmin: boolean;
}) {
  const [label, setLabel] = useState("");
  const [minted, setMinted] = useState<Minted | null>(null);
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState("");
  const agents = useAsync(() => (open ? api.agents() : Promise.resolve(null)), [open]);

  useEffect(() => {
    if (!open) {
      setMintError("");
      setMinting(false);
    }
  }, [open]);

  async function mint() {
    if (!canAdmin || minting) return;
    setMinting(true);
    setMintError("");
    try {
      const res = await api.mintEnrollToken(label.trim());
      setMinted({
        token: res.enroll_token,
        expires: res.expires_at,
        warning: res.history_warning,
        commands: res.commands,
      });
      setLabel("");
    } catch (err) {
      setMintError(err instanceof Error ? err.message : "Could not create an enrollment token.");
    } finally {
      setMinting(false);
    }
  }

  const data = agents.data;
  const commands = minted?.commands ?? data?.install.commands;

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Add endpoint"
      description="Install the agent on a new device. It enrolls once with an expiring single-use token and pulls work from the server; no inbound connection is opened to the device."
      footer={<Button onClick={() => onOpenChange(false)}>Close</Button>}
    >
      <div className="space-y-4">
        {agents.loading && !data ? <LoadingBlock label="Loading install instructions" /> : null}
        {agents.error ? <ErrorState message={agents.error.message} onRetry={agents.reload} /> : null}
        {data ? (
          <>
            {data.install.published ? (
              <>
                <Banner tone="info" title="Signed installers with expiring enrollment tokens">
                  Install agent version <span className="mono">{data.install.version}</span>
                  {data.install.base_url ? (
                    <>
                      {" "}from <span className="mono break-all">{data.install.base_url.replace(/\/$/, "")}</span>
                    </>
                  ) : null}
                  . Installers verify a published SHA-256 checksum before starting. Enrollment tokens are single use, expire after 24 hours and should be created on demand.
                </Banner>
                <div className="space-y-3">
                  <Field
                    label="Token label (optional)"
                    htmlFor="add-endpoint-token-label"
                    hint="Use a label such as the team or purpose. The token is shown once and expires automatically."
                  >
                    <Input
                      id="add-endpoint-token-label"
                      value={label}
                      onChange={(e) => setLabel(e.target.value)}
                      placeholder="e.g. finance laptops"
                      disabled={!canAdmin || minting}
                    />
                  </Field>
                  {!canAdmin ? (
                    <p className="text-xs text-muted">
                      Creating enrollment tokens requires the administrator role. You can still read the signed install instructions below.
                    </p>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="primary" size="sm" onClick={() => void mint()} disabled={!canAdmin || minting}>
                      {minting ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
                      {minting ? "Creating…" : minted ? "Create another token" : "Create enrollment token"}
                    </Button>
                    {minted ? (
                      <span role="status" className="text-xs text-muted">
                        Token expires {formatDate(minted.expires)}
                      </span>
                    ) : (
                      <span className="text-xs text-muted">No token is active in this dialog.</span>
                    )}
                  </div>
                  {mintError ? <Banner tone="danger" title="Could not create enrollment token">{mintError}</Banner> : null}
                  {minted ? (
                    <div className="space-y-2 rounded-md border border-low/35 bg-low-soft p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold">Enrollment token (shown once)</span>
                        <span className="mono break-all text-xs">{minted.token}</span>
                        <CopyButton value={minted.token} label="Copy enrollment token" />
                      </div>
                      <p className="text-xs leading-5 text-muted">
                        Single use: the next successful enrollment consumes it; expired or used tokens are refused. The install command embeds the token, so shell history may retain it — create a fresh token if that matters.
                        {minted.warning ? ` ${minted.warning}` : ""}
                      </p>
                    </div>
                  ) : null}
                </div>
                <div className="grid grid-cols-1 gap-3">
                  <CommandBlock title="Linux" command={commands?.linux ?? ""} />
                  <CommandBlock title="macOS" command={commands?.macos ?? ""} />
                  <CommandBlock title="Windows (PowerShell)" command={commands?.windows ?? ""} />
                </div>
                {data.install.oneoff_commands ? (
                  <Collapsible title="One-off scans without installing the background service" summary="Uses the same signed installer with --no-service">
                    <div className="grid grid-cols-1 gap-3">
                      <CommandBlock title="Linux (one-off)" command={data.install.oneoff_commands.linux ?? ""} />
                      <CommandBlock title="macOS (one-off)" command={data.install.oneoff_commands.macos ?? ""} />
                      <CommandBlock title="Windows (one-off)" command={data.install.oneoff_commands.windows ?? ""} />
                    </div>
                  </Collapsible>
                ) : null}
              </>
            ) : (
              <>
                <Banner tone="warn" title="No agent artifacts have been published yet">
                  Install commands are intentionally not shown: a copy-paste command pointing at a missing release would fail and could weaken installer verification. Publish the signed artifacts once, then the real commands appear here.
                </Banner>
                {data.install.build_steps?.length ? (
                  <Collapsible title="Build and publish steps" summary="Required before install commands are offered">
                    <ol className="list-decimal space-y-1 pl-5 text-sm">
                      {data.install.build_steps.map((step) => (
                        <li key={step} className="mono text-xs">{step}</li>
                      ))}
                    </ol>
                  </Collapsible>
                ) : null}
              </>
            )}
            <div className="flex items-start gap-2 border-t border-border pt-3 text-xs text-muted">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-low" aria-hidden="true" />
              <span>
                The server never runs arbitrary commands on endpoints. Enrollment binds an agent credential to the enrolled hostname; a renamed machine must be re-enrolled after revoking the old credential.
              </span>
            </div>
          </>
        ) : null}
      </div>
    </Modal>
  );
}
