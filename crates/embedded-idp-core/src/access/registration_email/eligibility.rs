//! Domain decisions over the facts read by an atomic registration operation.

use crate::{access::MembershipStatus, AccountStatus};

/// The registration-relevant projection of an existing identity. An
/// unrecognized stored status must not be treated as a missing identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationEmailAccountSnapshot {
    pub status: Option<AccountStatus>,
    pub registration_tenant: Option<String>,
    pub invalidated_at: i64,
}

impl RegistrationEmailAccountSnapshot {
    pub fn permits_registration(&self, tenant: &str, accepted_at: i64) -> bool {
        self.status == Some(AccountStatus::PendingVerification)
            && self.registration_tenant.as_deref() == Some(tenant)
            && accepted_at > self.invalidated_at
    }
}

/// A membership projection scoped to the requested tenant by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationEmailMembershipSnapshot {
    pub status: Option<MembershipStatus>,
    pub invalidated_at: Option<i64>,
}

impl RegistrationEmailMembershipSnapshot {
    pub fn permits_registration(&self, accepted_at: i64) -> bool {
        self.status == Some(MembershipStatus::Active)
            && self.invalidated_at.is_some_and(|at| accepted_at > at)
    }
}

/// Invalidation at the same instant as admission also makes it stale.
pub fn registration_email_is_fresh(accepted_at: i64, invalidated_at: Option<i64>) -> bool {
    invalidated_at.is_none_or(|at| accepted_at > at)
}

/// Select whether a prepared code may be issued. No account is a valid
/// new-identity case, but an existing account needs an eligible membership.
pub fn registration_email_can_prepare(
    tenant: &str,
    accepted_at: i64,
    account: Option<&RegistrationEmailAccountSnapshot>,
    membership: Option<RegistrationEmailMembershipSnapshot>,
    membership_deleted_at: Option<i64>,
    email_deleted_at: Option<i64>,
) -> bool {
    registration_email_is_fresh(accepted_at, email_deleted_at)
        && account.is_none_or(|account| {
            account.permits_registration(tenant, accepted_at)
                && membership.is_some_and(|membership| membership.permits_registration(accepted_at))
                // Preparation has historically used zero as the missing
                // membership tombstone floor.
                && registration_email_is_fresh(accepted_at, Some(membership_deleted_at.unwrap_or(0)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> RegistrationEmailAccountSnapshot {
        RegistrationEmailAccountSnapshot {
            status: Some(AccountStatus::PendingVerification),
            registration_tenant: Some("t1".into()),
            invalidated_at: 3,
        }
    }

    fn active() -> RegistrationEmailMembershipSnapshot {
        RegistrationEmailMembershipSnapshot {
            status: Some(MembershipStatus::Active),
            invalidated_at: Some(5),
        }
    }

    #[test]
    fn registration_for_an_absent_account_checks_the_email_tombstone() {
        assert!(registration_email_can_prepare(
            "t1", 8, None, None, None, None
        ));
        assert!(registration_email_can_prepare(
            "t1",
            8,
            None,
            None,
            None,
            Some(7)
        ));
        assert!(!registration_email_can_prepare(
            "t1",
            8,
            None,
            None,
            None,
            Some(8)
        ));
        assert!(!registration_email_can_prepare(
            "t1",
            8,
            None,
            None,
            None,
            Some(9)
        ));
    }

    #[test]
    fn an_existing_identity_requires_pending_state_matching_tenant_and_active_membership() {
        let mut a = pending();
        assert!(registration_email_can_prepare(
            "t1",
            8,
            Some(&a),
            Some(active()),
            None,
            None
        ));
        assert!(!registration_email_can_prepare(
            "t2",
            8,
            Some(&a),
            Some(active()),
            None,
            None
        ));
        assert!(!registration_email_can_prepare(
            "t1",
            8,
            Some(&a),
            None,
            None,
            None
        ));
        for status in [
            None,
            Some(AccountStatus::Active),
            Some(AccountStatus::Disabled),
        ] {
            a.status = status;
            assert!(!registration_email_can_prepare(
                "t1",
                8,
                Some(&a),
                Some(active()),
                None,
                None
            ));
        }
        for status in [
            None,
            Some(MembershipStatus::Suspended),
            Some(MembershipStatus::Removed),
        ] {
            let member = RegistrationEmailMembershipSnapshot { status, ..active() };
            assert!(!registration_email_can_prepare(
                "t1",
                8,
                Some(&pending()),
                Some(member),
                None,
                None
            ));
        }
    }

    #[test]
    fn a_personal_account_without_registration_tenant_cannot_enter_tenant_email_registration() {
        let personal = RegistrationEmailAccountSnapshot {
            status: Some(AccountStatus::PendingVerification),
            registration_tenant: None,
            invalidated_at: 0,
        };
        assert!(!registration_email_can_prepare(
            "t1",
            8,
            Some(&personal),
            Some(active()),
            None,
            None
        ));
        assert!(!personal.permits_registration("t1", 8));
    }

    #[test]
    fn preparation_rechecks_all_invalidation_boundaries_with_a_strict_cutoff() {
        let mut a = pending();
        let mut m = active();
        for at in [8, 9] {
            a.invalidated_at = at;
            assert!(!registration_email_can_prepare(
                "t1",
                8,
                Some(&a),
                Some(m),
                None,
                None
            ));
            a.invalidated_at = 7;
            m.invalidated_at = Some(at);
            assert!(!registration_email_can_prepare(
                "t1",
                8,
                Some(&a),
                Some(m),
                None,
                None
            ));
            m.invalidated_at = Some(7);
            assert!(!registration_email_can_prepare(
                "t1",
                8,
                Some(&a),
                Some(m),
                Some(at),
                None
            ));
            assert!(!registration_email_can_prepare(
                "t1",
                8,
                Some(&a),
                Some(m),
                None,
                Some(at)
            ));
        }
        assert!(registration_email_can_prepare(
            "t1",
            8,
            Some(&a),
            Some(m),
            Some(7),
            Some(7)
        ));
        m.invalidated_at = None;
        assert!(!registration_email_can_prepare(
            "t1",
            i64::MAX,
            Some(&a),
            Some(m),
            None,
            None
        ));
        a.invalidated_at = -1;
        m.invalidated_at = Some(-1);
        assert!(!registration_email_can_prepare(
            "t1",
            0,
            Some(&a),
            Some(m),
            None,
            None
        ));
    }
}
