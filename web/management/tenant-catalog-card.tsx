import { ProCard } from "@ant-design/pro-card";
import type { ReactNode } from "react";

export default function TenantCatalogCard({ children }: { children: ReactNode }) {
  return <ProCard size="small" ghost style={{ minWidth: 0 }} bodyStyle={{ padding: 0 }}>{children}</ProCard>;
}
