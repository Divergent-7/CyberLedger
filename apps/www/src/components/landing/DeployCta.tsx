import { CopyInstallButton, DeployAuthActions } from "@/components/landing/LandingAuthActions";

const LINUX_INSTALL_CMD = "curl -sSL https://www.cyberledger.dev/install.sh | sudo bash";
const WINDOWS_INSTALL_CMD =
  'powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://www.cyberledger.dev/install.ps1 | iex"';

export function DeployCta() {
  return (
    <section
      id="start"
      aria-labelledby="deploy-heading"
      className="border-line border-t py-20 sm:py-24"
    >
      <div className="mx-auto w-full max-w-[1120px] px-5 sm:px-7">
        <div className="border-line bg-panel grid grid-cols-1 items-center gap-8 rounded-lg border p-6 sm:p-10 lg:grid-cols-[1.05fr_1fr]">
          <div>
            <h2
              id="deploy-heading"
              className="text-ink text-[clamp(1.65rem,3vw,2.15rem)] leading-[1.15] font-semibold tracking-[-0.03em]"
            >
              Protect your first server today.
            </h2>
            <p className="text-ink-secondary mt-3 max-w-[440px] text-[15px] leading-[1.6]">
              Install the cyberLedger agent on any Linux or Windows host and see your first insights
              in minutes.
            </p>
            <DeployAuthActions />
          </div>

          <div className="border-line bg-well overflow-hidden rounded-lg border">
            <div className="border-line bg-surface/50 text-ink-muted flex items-center justify-between border-b px-4 py-2.5 font-mono text-[11.5px]">
              <span>Linux &amp; Windows quick install</span>
              <span>UFW / Windows Firewall</span>
            </div>
            <div className="flex flex-col gap-2.5 p-4 font-mono text-[12.5px]">
              <div className="border-line bg-panel flex items-center justify-between gap-3 rounded-md border px-3 py-2.5">
                <code className="text-ink overflow-x-auto whitespace-nowrap">
                  <span className="text-accent mr-2">$</span>
                  {LINUX_INSTALL_CMD}
                </code>
                <CopyInstallButton command={LINUX_INSTALL_CMD} />
              </div>
              <div className="border-line bg-panel flex items-center justify-between gap-3 rounded-md border px-3 py-2.5">
                <code className="text-ink overflow-x-auto whitespace-nowrap">
                  <span className="text-accent mr-2">&gt;</span>
                  {WINDOWS_INSTALL_CMD}
                </code>
                <CopyInstallButton command={WINDOWS_INSTALL_CMD} />
              </div>
              <div
                aria-hidden="true"
                className="text-ink-muted mt-1 flex flex-col gap-1 text-[11.5px]"
              >
                <div>
                  Attached collectors: UFW / Windows Firewall, Security Event Log, sshd, nginx
                </div>
                <div className="text-safe">Agent online. Streaming to cyberLedger console.</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
