import { Badge } from "antd";

const dotColors = {
  active: "#267051", allow: "#267051",
  pending: "#996315", pending_verification: "#996315", suspended: "#996315",
  deny: "#ad373d", revoked: "#ad373d",
  archived: "#697778", closed: "#697778", disabled: "#697778", expired: "#697778",
  removed: "#697778", unbound: "#697778",
} as const;

export function ManagementStatus({ state, children }: { state: keyof typeof dotColors; children: string }) {
  return <Badge color={dotColors[state]} text={children} />;
}
