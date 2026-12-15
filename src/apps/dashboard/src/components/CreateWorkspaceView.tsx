import { CreateOrganizationSchema } from "@cyberledger/contracts";
import { CyberLedgerMark } from "@cyberledger/ui";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import type { z } from "zod";

interface CreateWorkspaceViewProps {
  errorMessage: string | null;
  creating: boolean;
  signingOut: boolean;
  onCreate: (name: string) => Promise<void>;
  onSignOut: () => void;
}

type OrgFormValues = z.infer<typeof CreateOrganizationSchema>;

export function CreateWorkspaceView({
  errorMessage,
  creating,
  signingOut,
  onCreate,
  onSignOut,
}: CreateWorkspaceViewProps) {
  const {
    register,
    handleSubmit,
    watch,
    formState: { errors },
  } = useForm<OrgFormValues>({
    resolver: zodResolver(CreateOrganizationSchema),
    defaultValues: { name: "" },
  });

  const nameVal = watch("name");

  const onSubmit = handleSubmit(async (values) => {
    await onCreate(values.name);
  });

  return (
    <div className="bg-canvas text-ink flex min-h-svh flex-col items-center justify-center px-4">
      <div className="border-line bg-panel w-full max-w-[420px] rounded-lg border p-6">
        <div className="mb-4">
          <CyberLedgerMark size={20} />
        </div>
        <h1 className="text-[16px] font-semibold tracking-[-0.02em]">
          Create your security workspace
        </h1>
        <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
          Your account isn&apos;t linked to an organization yet. Create a workspace to provision API
          keys, ingest telemetry, and manage SOAR policies.
        </p>

        <form onSubmit={(e) => void onSubmit(e)} className="mt-4 flex flex-col gap-3">
          <div>
            <label
              htmlFor="orgNameInput"
              className="text-ink-secondary block text-[12px] font-medium"
            >
              Workspace name
            </label>
            <input
              id="orgNameInput"
              type="text"
              placeholder="Acme Security Ops"
              maxLength={80}
              {...register("name")}
              className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-9 w-full rounded-md border px-3 text-[13px] focus:outline-none"
            />
          </div>
          {errors.name ? (
            <p className="text-danger text-[12px]">{errors.name.message}</p>
          ) : errorMessage ? (
            <p className="text-danger text-[12px]">{errorMessage}</p>
          ) : null}
          <div className="flex items-center justify-between gap-2 pt-1">
            <button
              type="button"
              onClick={onSignOut}
              disabled={signingOut}
              className="border-line bg-surface text-ink-secondary hover:text-ink h-8 cursor-pointer rounded-md border px-3 text-[12px] font-medium disabled:opacity-50"
            >
              Sign out
            </button>
            <button
              type="submit"
              disabled={creating || nameVal.trim().length < 2}
              className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-4 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {creating ? "Creating..." : "Create workspace"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
