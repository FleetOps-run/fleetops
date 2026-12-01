import { Copy, Download, RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import { keys } from "@/api/queries";
import {
  disableTwoFactor,
  enableTwoFactor,
  getTwoFactor,
  renewRecoveryCodes,
  setupTwoFactor,
} from "@/api/gen/sdk.gen";
import type { TwoFactorSetup } from "@/api/gen/types.gen";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { errorMessage } from "@/lib/errors";
import { FormError } from "./AuthLayout";

/** Two-factor sign-in with an authenticator app: set up, recovery codes, turn off. */
export function TwoFactorCard() {
  const qc = useQueryClient();
  const status = useQuery({ queryKey: keys.twoFactor, queryFn: async () => (await getTwoFactor()).data });
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null);
  // Shown once, right after they're made.
  const [codes, setCodes] = useState<string[] | null>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.twoFactor });
    void qc.invalidateQueries({ queryKey: keys.me });
    void qc.invalidateQueries({ queryKey: keys.sessions });
  };
  const start = useMutation({
    mutationFn: async () => (await setupTwoFactor()).data,
    onSuccess: setSetup,
  });

  let body;
  if (codes) {
    body = <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />;
  } else if (setup) {
    body = (
      <SetUp
        setup={setup}
        onEnabled={(c) => {
          setSetup(null);
          setCodes(c);
          refresh();
          toast.success("Two-factor sign-in is on");
        }}
        onCancel={() => {
          setSetup(null);
          // Drops the half-done setup.
          void disableTwoFactor({ body: { code: "" } });
        }}
      />
    );
  } else if (status.data?.enabled) {
    body = (
      <Enabled
        left={status.data.recovery_codes_left}
        onCodes={(c) => {
          setCodes(c);
          refresh();
        }}
        onDisabled={() => {
          refresh();
          toast.success("Two-factor sign-in is off");
        }}
      />
    );
  } else {
    body = (
      <div className="grid gap-4">
        <p className="text-sm text-muted-foreground">
          Sign in with a code from an authenticator app (1Password, Google Authenticator, Authy…) as well as your
          password. Single sign-on is left to your identity provider.
        </p>
        <FormError message={status.error ? errorMessage(status.error) : start.error ? errorMessage(start.error) : null} />
        <Button className="justify-self-start" disabled={!status.data || start.isPending} onClick={() => start.mutate()}>
          <ShieldCheck aria-hidden />
          Set up
        </Button>
      </div>
    );
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>Two-factor sign-in</CardTitle>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}

function CodeInput({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  return (
    <Input
      id={id}
      autoComplete="one-time-code"
      required
      maxLength={32}
      spellCheck={false}
      className="max-w-48 font-mono"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

function SetUp({
  setup,
  onEnabled,
  onCancel,
}: {
  setup: TwoFactorSetup;
  onEnabled: (codes: string[]) => void;
  onCancel: () => void;
}) {
  const [code, setCode] = useState("");
  const m = useMutation({
    mutationFn: async () => (await enableTwoFactor({ body: { code } })).data,
    onSuccess: (r) => onEnabled(r.codes),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    m.mutate();
  };
  return (
    <form onSubmit={submit} className="grid gap-4">
      <p className="text-sm text-muted-foreground">
        Scan this with your authenticator app, then enter the 6-digit code it shows. Turning it on signs out your other
        sessions.
      </p>
      <img
        src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`}
        alt="QR code for your authenticator app"
        width={200}
        height={200}
        className="rounded-md bg-white p-2"
      />
      <div className="grid gap-1 text-sm">
        <span className="text-muted-foreground">Can't scan it? Enter this key:</span>
        <code className="font-mono break-all select-all" aria-label="Setup key">
          {setup.secret.replace(/(.{4})/g, "$1 ").trim()}
        </code>
      </div>
      <div className="grid gap-2">
        <Label htmlFor="setup-code">Code</Label>
        <CodeInput id="setup-code" value={code} onChange={setCode} />
      </div>
      <FormError message={m.error ? errorMessage(m.error) : null} />
      <div className="flex gap-2">
        <Button type="submit" disabled={m.isPending}>
          <ShieldCheck aria-hidden />
          Turn on
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const text = codes.join("\n") + "\n";
  const copy = () => {
    void navigator.clipboard?.writeText(text).then(() => toast.success("Copied"));
  };
  const download = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    a.download = "fleetops-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(a.href);
  };
  return (
    <div className="grid gap-4">
      <p className="text-sm">
        Save these recovery codes somewhere safe. Each one signs you in once if you lose your authenticator. They won't
        be shown again.
      </p>
      <ul aria-label="Recovery codes" className="grid max-w-sm grid-cols-2 gap-x-6 gap-y-1 font-mono text-sm">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" onClick={copy}>
          <Copy aria-hidden />
          Copy
        </Button>
        <Button type="button" variant="outline" onClick={download}>
          <Download aria-hidden />
          Download
        </Button>
        <Button type="button" onClick={onDone}>
          I've saved them
        </Button>
      </div>
    </div>
  );
}

function Enabled({
  left,
  onCodes,
  onDisabled,
}: {
  left: number;
  onCodes: (codes: string[]) => void;
  onDisabled: () => void;
}) {
  const [code, setCode] = useState("");
  const renew = useMutation({
    mutationFn: async () => (await renewRecoveryCodes({ body: { code } })).data,
    onSuccess: (r) => {
      setCode("");
      onCodes(r.codes);
    },
  });
  const off = useMutation({
    mutationFn: () => disableTwoFactor({ body: { code } }),
    onSuccess: () => {
      setCode("");
      onDisabled();
    },
  });
  const error = renew.error ?? off.error;
  const busy = renew.isPending || off.isPending;
  return (
    <div className="grid gap-4">
      <p className="text-sm">
        <span className="font-medium text-state-run-text">On.</span>{" "}
        <span className={left <= 2 ? "text-destructive" : "text-muted-foreground"}>
          {left === 1 ? "1 recovery code left" : `${left} recovery codes left`}.
        </span>
      </p>
      <form
        className="grid gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          renew.mutate();
        }}
      >
        <div className="grid gap-2">
          <Label htmlFor="manage-code">Code from your app, or a recovery code</Label>
          <CodeInput id="manage-code" value={code} onChange={setCode} />
        </div>
        <FormError message={error ? errorMessage(error) : null} />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="outline" disabled={busy}>
            <RefreshCw aria-hidden />
            New recovery codes
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy || !code}
            onClick={() => {
              renew.reset();
              off.mutate();
            }}
          >
            <ShieldOff aria-hidden />
            Turn off
          </Button>
        </div>
      </form>
    </div>
  );
}
