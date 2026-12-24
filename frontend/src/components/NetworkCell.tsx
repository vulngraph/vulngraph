import { Link } from "@tanstack/react-router";
import { GlobeIcon } from "../lib/assetMeta";

export type NetworkAddress = {
  public_ip?: string;
  domain?: string;
  private_ip?: string;
  endpoint?: string;
};

// NetworkCell shows the most public address first: a public IP or domain (the
// globe marks a public address, not an exposure verdict, which is the
// exposure_tier's); otherwise the private IP / endpoint; else —.
export function NetworkCell({ a }: { a: NetworkAddress }) {
  if (a.public_ip) {
    return (
      <Link to="/investigate/assets" search={{ q: a.public_ip } as Record<string,string>} className="inline-flex items-center gap-1.5" title={`Filter assets by IP: ${a.public_ip}`}>
        <GlobeIcon className="h-3 w-3 shrink-0 text-teal" />
        <span className="font-mono text-[11px] text-teal">{a.public_ip}</span>
      </Link>
    );
  }
  if (a.domain) {
    return (
      <a href={'https://'+a.domain} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 min-w-0 hover:underline" title={`Open ${a.domain} in browser`}>
        <GlobeIcon className="h-3 w-3 shrink-0 text-teal" />
        <span className="truncate font-mono text-[11px] text-teal">{a.domain}</span>
      </a>
    );
  }
  if (a.private_ip) {
    return (
      <span className="font-mono text-[11px] text-text-3" title="Private IP">
        {a.private_ip}
      </span>
    );
  }
  if (a.endpoint) {
    return (
      <span className="block max-w-[200px] truncate font-mono text-[11px] text-text-3" title={a.endpoint}>
        {a.endpoint}
      </span>
    );
  }
  return <span className="text-[11px] text-text-3">—</span>;
}
