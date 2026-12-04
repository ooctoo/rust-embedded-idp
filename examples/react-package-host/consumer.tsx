import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import {
  ManagementClient, TenantMemberActions, TenantMemberDirectory,
} from "@embedded-idp/react/admin";
import "@embedded-idp/react/style.css";
import "@embedded-idp/react/admin/style.css";

const identity = new EmbeddedIdentityClient("/product");
const management = new ManagementClient("/api");

export function Consumer() {
  return <>
    <EmbeddedAuth client={identity} beforeSessionChange={() => true} />
    <TenantMemberDirectory client={management} tenant="product-a"
      renderMemberActions={member => <TenantMemberActions client={management}
        tenant="product-a" member={member} status roles />} />
  </>;
}
