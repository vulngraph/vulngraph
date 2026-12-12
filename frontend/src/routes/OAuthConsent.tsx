import { useState } from "react";
import { useRouterState } from "@tanstack/react-router";
import { Card, ErrorNote, Loading, PageHeader } from "../components/ui";
import { FormField } from "../components/form";
import { useDecideOAuthRequest, useOAuthRequest } from "../lib/queries";
import { splitList } from "./ApiKeys";
import { browser } from "../lib/returnTo";

// What a refused authorization request means. The description in the URL is
// not shown: anyone can put text in a link to this page.
const REFUSALS: Record<string, string> = {
  invalid_client:
    "the client is not registered here (a registration nobody uses is removed after a day); clear the client's saved sign-in for this server and connect again",
  invalid_request: "the client's redirect address is not one it registered, or the request is malformed",
  temporarily_unavailable: "too many requests are pending; try again in a few minutes",
};

const ROLE_RANK: Record<string, number> = { read: 1, write: 2, admin: 3 };
const ROLE_LABEL: Record<string, string> = {
  read: "read: query the graph, assets and findings",
  write: "write: also notes and refresh requests",
  admin: "admin: also propose fixes and carry out approved ones",
};

// schemeOf is a redirect URI's scheme without the colon, lower-cased; "" when
// it does not parse.
function schemeOf(uri: string): string {
  try {
    return new URL(uri).protocol.replace(/:$/, "").toLowerCase();
  } catch {
    return "";
  }
}

// The page an MCP client sends a person to (GET /oauth/authorize redirects
// here). The person sees who is asking and the full address the code goes to,
// picks the role (no higher than asked for or held) and optional limits, and
// decides.
export function OAuthConsent() {
  const params = new URLSearchParams(useRouterState({ select: (st) => st.location.searchStr }));
  const id = params.get("request") ?? "";
  const error = params.get("error");
  const { data, isLoading, error: loadError } = useOAuthRequest(error ? "" : id);
  const decide = useDecideOAuthRequest();
  const [role, setRole] = useState<string>("");
  const [tools, setTools] = useState("");
  const [accounts, setAccounts] = useState("");

  if (error) {
    return (
      <div className="space-y-4">
        <PageHeader title="Connect an MCP client" />
        <ErrorNote message={`The client's request was refused (${error}): ${REFUSALS[error] ?? "the authorization request is invalid"}. Start the connection again from the client.`} />
      </div>
    );
  }
  if (isLoading) return <Loading />;
  if (loadError || !data) {
    return (
      <div className="space-y-4">
        <PageHeader title="Connect an MCP client" />
        <ErrorNote message="This request has expired or was already decided. Start the connection again from the client." />
      </div>
    );
  }

  const roles = ["read", "write", "admin"].filter(
    (r) => ROLE_RANK[r] <= ROLE_RANK[data.requested_role] && ROLE_RANK[r] <= ROLE_RANK[data.max_role],
  );
  // The least access by default; the person raises it if they mean to.
  const chosen = role || roles[0];
  const scheme = schemeOf(data.redirect_uri);
  const nativeApp = scheme !== "http" && scheme !== "https";

  function go(approve: boolean) {
    decide.mutate(
      { id, approve, role: chosen, allowed_tools: splitList(tools), allowed_accounts: splitList(accounts) },
      { onSuccess: (res) => browser.assign(res.redirect_to) },
    );
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Connect an MCP client" />
      <Card className="max-w-xl space-y-3">
        <p className="text-xs text-text">
          <span className="font-medium">{data.client_name}</span> wants to use Vulngraph's MCP endpoint as you.
        </p>
        <p className="text-xs text-text-2">
          The approval goes to <span className="break-all font-mono text-teal">{data.redirect_uri}</span>
          {data.loopback ? " (a program on your own computer)." : "."} The client named itself; Vulngraph has not
          verified that name.
        </p>
        {nativeApp && (
          <p className="rounded border border-amber/30 bg-amber/10 px-2 py-1.5 text-xs text-amber">
            This address opens whichever app on your computer handles <span className="font-mono">{scheme}:</span> links,
            not a website. Approve only if you started this connection from that app.
          </p>
        )}
        {!data.loopback && !nativeApp && (
          <p className="rounded border border-amber/30 bg-amber/10 px-2 py-1.5 text-xs text-amber">
            Approve only if you started this connection and you expect {data.redirect_host} to receive it.
          </p>
        )}
        <FormField as="select" label="Access" value={chosen} onChange={(e) => setRole(e.target.value)}>
          {roles.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </FormField>
        <FormField
          label="Limit to MCP tools (optional)"
          type="text"
          placeholder="e.g. run_cypher, list_findings"
          value={tools}
          onChange={(e) => setTools(e.target.value)}
        />
        <FormField
          label="Limit to accounts (optional)"
          type="text"
          placeholder="e.g. 123456789012, prod-project"
          value={accounts}
          onChange={(e) => setAccounts(e.target.value)}
        />
        <p className="text-xs text-text-3">
          The client's token works only on the MCP endpoint, lasts an hour and is renewed while the client is used.
          A person still approves every change it proposes. Disconnect it any time under Settings → MCP.
        </p>
        {decide.isError && <ErrorNote message={(decide.error as Error).message} />}
        <div className="flex gap-2">
          <button
            onClick={() => go(true)}
            disabled={decide.isPending}
            className="rounded border border-teal/50 bg-teal/10 px-3 py-1.5 text-xs text-teal hover:bg-teal/20 disabled:opacity-50"
          >
            Approve
          </button>
          <button
            onClick={() => go(false)}
            disabled={decide.isPending}
            className="rounded border border-border-subtle px-3 py-1.5 text-xs text-text-2 hover:text-text disabled:opacity-50"
          >
            Deny
          </button>
        </div>
      </Card>
    </div>
  );
}
