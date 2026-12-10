use super::*;

pub(super) struct ManagementTokens;
impl AccessTokenIssuer for ManagementTokens {
    fn issue_access_token(
        &self,
        t: &str,
        s: &str,
        a: &str,
        c: &str,
        n: SystemTime,
    ) -> Result<IssuedAccessToken, TokenError> {
        let mut token = Tok.issue_access_token(t, s, a, c, n)?;
        token.token = SecretString::new(format!("management:{}", token.token.expose_secret()));
        Ok(token)
    }
}
impl ScopedAccessTokenIssuer for ManagementTokens {
    fn issue_scoped_access_token(
        &self,
        t: &str,
        s: &str,
        a: &str,
        c: &str,
        n: SystemTime,
        _: &str,
    ) -> Result<IssuedAccessToken, TokenError> {
        self.issue_access_token(t, s, a, c, n)
    }
}
impl TokenIssuer for ManagementTokens {
    fn issue_session_tokens(
        &self,
        t: &str,
        s: &str,
        a: &str,
        c: &str,
        v: u64,
        n: SystemTime,
    ) -> Result<IssuedTokenBundle, TokenError> {
        let mut tokens = Tok.issue_session_tokens(t, s, a, c, v, n)?;
        tokens.access_token = self.issue_access_token(t, s, a, c, n)?.token;
        Ok(tokens)
    }
}
impl AccessTokenValidator for ManagementTokens {
    fn validate_access_token(
        &self,
        token: &str,
        n: SystemTime,
    ) -> Result<Option<ValidatedAccessToken>, TokenError> {
        let Some(raw) = token.strip_prefix("management:") else {
            return Ok(None);
        };
        Ok(Tok.validate_access_token(raw, n)?.map(|mut t| {
            t.purpose = AccessTokenPurpose::Management;
            t.token = SecretString::new(token);
            t
        }))
    }
}
pub(super) fn management(
    mode: TenancyMode,
    policy: LoginTenantPolicy,
    s: S,
) -> CoreManagementAuthenticationService<S, ManagementTokens, G, Dg, C, I> {
    CoreManagementAuthenticationService::new(
        mode,
        AuthConfig {
            access_token_ttl_secs: 60,
            refresh_token_ttl_secs: 120,
            session_ttl_secs: 120,
            allow_local_registration: true,
            verification_code_ttl_secs: 60,
            password_min_length: 8,
            password_max_length: 128,
        },
        TenantLoginEntry {
            client_id: "web".into(),
            login_entry: "login".into(),
            policy,
            require_device_proof: false,
        },
        s,
        ManagementTokens,
        G,
        Dg,
        C,
        I,
    )
    .unwrap()
}

#[test]
fn governance_scope_lists_only_manageable_tenants_and_rechecks_each_entry() {
    let store = seed();
    {
        let mut data = store.0.lock().unwrap();
        let mut tenant = data.tenants["t1"].clone();
        tenant.id = "t3".into();
        data.tenants.insert(tenant.id.clone(), tenant);
        data.members.push(m("t3", "a"));
    }
    let management = management(
        TenancyMode::Enabled,
        LoginTenantPolicy::ChooseAfterAuthentication,
        store.clone(),
    );
    let business = svc(LoginTenantPolicy::ChooseAfterAuthentication, store.clone());
    let TenantLoginOutcome::SelectionRequired(ticket) = management.login(login()).unwrap() else {
        panic!()
    };
    let TenantLoginOutcome::SelectionRequired(other) = business.login(login()).unwrap() else {
        panic!()
    };
    let page = management
        .list_tenants(ticket.ticket.clone(), AccessPageRequest::default())
        .unwrap();
    assert_eq!(
        page.items
            .iter()
            .map(|r| r.tenant.id.as_str())
            .collect::<Vec<_>>(),
        ["t1", "t2"]
    );
    let business_page = business
        .list_tenants(other.ticket.clone(), AccessPageRequest::default())
        .unwrap();
    assert_eq!(business_page.items.len(), 3);
    assert!(management
        .select_tenant(ticket.ticket.clone(), "t3".into())
        .is_err());
    assert!(business.select_tenant(other.ticket, "t3".into()).is_ok());
    let fixed = self::management(
        TenancyMode::Enabled,
        LoginTenantPolicy::Fixed {
            tenant_id: "t3".into(),
        },
        store.clone(),
    );
    assert!(fixed.login(login()).is_err());
    let session = management
        .select_tenant(ticket.ticket, "t1".into())
        .unwrap();
    let switch = management
        .begin_switch(session.tokens.access_token.clone())
        .unwrap();
    store
        .0
        .lock()
        .unwrap()
        .managed_tenants
        .retain(|id| id != "t1");
    assert!(management
        .select_tenant(switch.ticket, "t2".into())
        .is_err());
    assert!(management
        .authenticate(session.tokens.access_token, "request".into())
        .is_err());
    assert!(management
        .rotate_refresh(session.tokens.refresh_token)
        .is_err());
}

#[test]
fn isolated_management_browser_selection_keeps_channel_and_purpose_boundaries() {
    let store = seed();
    let normal = management(
        TenancyMode::Enabled,
        LoginTenantPolicy::ChooseAfterAuthentication,
        store.clone(),
    )
    .with_restricted_browser_isolation(120)
    .unwrap();
    let browser = management(
        TenancyMode::Enabled,
        LoginTenantPolicy::ChooseAfterAuthentication,
        store.clone(),
    )
    .with_restricted_browser_isolation(120)
    .unwrap()
    .into_restricted_browser(120)
    .unwrap();
    // Use the same client and entry deliberately: only purpose distinguishes it.
    let business = svc(LoginTenantPolicy::ChooseAfterAuthentication, store.clone())
        .with_restricted_browser_isolation(120)
        .unwrap();
    let TenantLoginOutcome::SelectionRequired(ticket) = browser.browser_login(login()).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        normal.select_tenant(ticket.ticket.clone(), "t1".into()),
        Err(TenantAuthError::InvalidSelection)
    );
    assert_eq!(
        business.list_tenants(ticket.ticket.clone(), AccessPageRequest::default()),
        Err(TenantAuthError::InvalidSelection)
    );
    assert_eq!(
        business.select_tenant(ticket.ticket.clone(), "t1".into()),
        Err(TenantAuthError::InvalidSelection)
    );
    let page = normal
        .list_tenants(ticket.ticket.clone(), AccessPageRequest::default())
        .unwrap();
    assert!(!page.items.is_empty());
    assert!(page.items.iter().all(|item| item.tenant.id != "0"));
    assert!(store.0.lock().unwrap().selections[0].consumed_at.is_none());
    assert!(store.0.lock().unwrap().sessions.is_empty());
    let session = browser.browser_select(ticket.ticket, "t1".into()).unwrap();
    assert_eq!(session.session.purpose, AccessTokenPurpose::Management);
    assert_eq!(
        session.session.expires_at,
        C.now() + Duration::from_secs(120)
    );
    assert!(store.0.lock().unwrap().selections[0].consumed_at.is_some());
}

#[test]
fn management_sessions_refresh_and_logout_are_separate_from_business_in_both_modes() {
    for mode in [TenancyMode::Disabled, TenancyMode::Enabled] {
        let s = seed();
        s.0.lock().unwrap().members.push(m("0", "a"));
        let fixed = LoginTenantPolicy::Fixed {
            tenant_id: "0".into(),
        };
        let admin = management(mode, fixed.clone(), s.clone());
        let TenantLoginOutcome::Authenticated(session) = admin.login(login()).unwrap() else {
            panic!()
        };
        assert_eq!(session.session.purpose, AccessTokenPurpose::Management);
        assert_eq!(
            admin
                .session_info(session.tokens.access_token.clone())
                .unwrap()
                .account_name
                .as_deref(),
            Some("Account A")
        );
        let context = admin
            .authenticate(session.tokens.access_token.clone(), "request".into())
            .unwrap();
        assert_eq!(context.actor.tenant_id, "0");
        assert_eq!(context.authentication_source, "management_access");
        assert!(admin
            .authenticate(session.tokens.access_token.clone(), "".into())
            .is_err());
        if mode == TenancyMode::Disabled {
            let business = svc_mode(mode, fixed, s.clone());
            let TenantLoginOutcome::Authenticated(b) = business.login(login()).unwrap() else {
                panic!()
            };
            assert!(admin
                .authenticate(b.tokens.access_token, "request".into())
                .is_err());
            assert!(admin.rotate_refresh(b.tokens.refresh_token).is_err());
            assert!(business
                .authenticate(session.tokens.access_token.clone())
                .is_err());
            assert!(business
                .rotate_refresh(session.tokens.refresh_token.clone())
                .is_err());
            // Even a correctly signed management credential must refer to a management session.
            s.0.lock()
                .unwrap()
                .sessions
                .iter_mut()
                .find(|x| x.id == session.session.id)
                .unwrap()
                .purpose = AccessTokenPurpose::Business;
            assert!(admin
                .authenticate(session.tokens.access_token.clone(), "request".into())
                .is_err());
            assert!(admin
                .rotate_refresh(session.tokens.refresh_token.clone())
                .is_err());
            s.0.lock()
                .unwrap()
                .sessions
                .iter_mut()
                .find(|x| x.id == session.session.id)
                .unwrap()
                .purpose = AccessTokenPurpose::Management;
        }
        let TenantRefreshOutcome::Rotated { tokens, .. } =
            admin.rotate_refresh(session.tokens.refresh_token).unwrap()
        else {
            panic!()
        };
        admin.logout(tokens.access_token.token.clone()).unwrap();
        assert!(admin
            .authenticate(tokens.access_token.token, "request".into())
            .is_err());
        assert!(admin.rotate_refresh(tokens.refresh_token).is_err());
    }
}

#[test]
fn management_selection_cannot_exchange_business_tickets_or_enter_platform_domain() {
    let s = seed();
    let admin = management(
        TenancyMode::Enabled,
        LoginTenantPolicy::ChooseAfterAuthentication,
        s.clone(),
    );
    let business = svc(LoginTenantPolicy::ChooseAfterAuthentication, s.clone());
    let TenantLoginOutcome::SelectionRequired(a) = admin.login(login()).unwrap() else {
        panic!()
    };
    let TenantLoginOutcome::SelectionRequired(b) = business.login(login()).unwrap() else {
        panic!()
    };
    assert!(admin.select_tenant(b.ticket, "t1".into()).is_err());
    assert!(business
        .select_tenant(a.ticket.clone(), "t1".into())
        .is_err());
    assert!(admin.select_tenant(a.ticket.clone(), "0".into()).is_err());
    let page = admin
        .list_tenants(a.ticket.clone(), AccessPageRequest::default())
        .unwrap();
    assert!(page.items.iter().all(|t| t.tenant.id != "0"));
    let session = admin.select_tenant(a.ticket, "t1".into()).unwrap();
    assert_eq!(session.session.purpose, AccessTokenPurpose::Management);
    let switch = admin
        .begin_switch(session.tokens.access_token.clone())
        .unwrap();
    let next = admin.select_tenant(switch.ticket, "t2".into()).unwrap();
    assert_eq!(next.session.purpose, AccessTokenPurpose::Management);
    s.0.lock()
        .unwrap()
        .members
        .iter_mut()
        .find(|m| m.tenant_id == "t2")
        .unwrap()
        .status = MembershipStatus::Suspended;
    assert!(admin
        .authenticate(next.tokens.access_token, "request".into())
        .is_err());
    assert!(admin.rotate_refresh(next.tokens.refresh_token).is_err());
    s.0.lock().unwrap().fail_insert = true;
    let count = s.0.lock().unwrap().sessions.len();
    let fixed = management(
        TenancyMode::Enabled,
        LoginTenantPolicy::Fixed {
            tenant_id: "t1".into(),
        },
        s.clone(),
    );
    assert!(fixed.login(login()).is_err());
    assert_eq!(s.0.lock().unwrap().sessions.len(), count);
}
