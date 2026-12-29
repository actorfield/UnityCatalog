use casbin::{CoreApi, Enforcer, MgmtApi};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::RwLock;
use uc_errors::{ErrorCode, UcError};
use uc_types::Privilege;
use uuid::Uuid;

// ── Authorizer trait ──────────────────────────────────────────────────────────

#[async_trait::async_trait]
pub trait Authorizer: Send + Sync {
    async fn authorize(
        &self,
        principal: Uuid,
        resource: Uuid,
        privilege: Privilege,
    ) -> Result<bool, UcError>;
    async fn authorize_any(
        &self,
        principal: Uuid,
        resource: Uuid,
        privileges: &[Privilege],
    ) -> Result<bool, UcError>;
    /// For each of `resources`: whether `principal`, or a group it is in,
    /// holds a grant implying one of `privileges` on it or on an ancestor, an
    /// OWNER's on an ancestor included, under either [`AuthzModel`]. What
    /// [`Authorizer::authorize_any`] or [`Authorizer::owns`] answers one at a
    /// time, but reading the grants once: for lists, where a check per item
    /// scans every grant for each item the caller cannot see.
    async fn holds_any_each(
        &self,
        principal: Uuid,
        resources: &[Uuid],
        privileges: &[Privilege],
    ) -> Result<Vec<bool>, UcError>;
    /// Whether `principal`, or a group it is in, holds OWNER on `resource` or
    /// on one of its ancestors. The same under every [`AuthzModel`].
    async fn owns(&self, principal: Uuid, resource: Uuid) -> Result<bool, UcError>;
    /// A copy in memory of every membership and object link, and of the
    /// grants that can apply to `principal`, matched under `model`: to see
    /// what another model would answer for that principal, and only for it.
    /// `None` when there is no policy (authorization off).
    async fn under_model(
        &self,
        model: AuthzModel,
        principal: Uuid,
    ) -> Result<Option<Arc<dyn Authorizer>>, UcError>;
    async fn grant(
        &self,
        principal: Uuid,
        resource: Uuid,
        privilege: Privilege,
    ) -> Result<(), UcError>;
    async fn revoke(
        &self,
        principal: Uuid,
        resource: Uuid,
        privilege: Privilege,
    ) -> Result<(), UcError>;
    async fn add_hierarchy_child(&self, parent: Uuid, child: Uuid) -> Result<(), UcError>;
    /// Remove `resource`'s own link to its parent (the `g2` rows where it is
    /// the child). Despite the name, it does not touch the resource's children.
    async fn remove_hierarchy_children(&self, resource: Uuid) -> Result<(), UcError>;
    /// Remove every grant (`p` row) on `resource`, for every principal. Used
    /// when the resource is deleted, so the policy store does not keep rows for
    /// objects that no longer exist.
    async fn remove_grants_on_resource(&self, resource: Uuid) -> Result<(), UcError>;
    /// List all privileges a principal has on a specific resource.
    async fn list_privileges(
        &self,
        principal: Uuid,
        resource: Uuid,
    ) -> Result<Vec<Privilege>, UcError>;
    /// List all (principal, privileges) pairs for a resource.
    async fn list_grants_on_resource(
        &self,
        resource: Uuid,
    ) -> Result<Vec<(Uuid, Vec<Privilege>)>, UcError>;
    /// Make `member` (a user) a member of `group`: every grant to the group
    /// then authorizes the member too.
    async fn add_member(&self, group: Uuid, member: Uuid) -> Result<(), UcError>;
    async fn remove_member(&self, group: Uuid, member: Uuid) -> Result<(), UcError>;
    /// The members of `group`.
    async fn members(&self, group: Uuid) -> Result<Vec<Uuid>, UcError>;
    /// The groups `member` belongs to.
    async fn groups_of(&self, member: Uuid) -> Result<Vec<Uuid>, UcError>;
    /// Forget a deleted group: its memberships and every grant to it.
    async fn remove_group(&self, group: Uuid) -> Result<(), UcError>;
    /// Forget a deleted user's memberships.
    async fn remove_memberships_of(&self, member: Uuid) -> Result<(), UcError>;
}

/// Membership rows are `g` rows stored as `[group, member]`: the matcher's
/// `g(p.sub, r.sub)` reads "the granted principal covers the caller", the
/// same order as `g3`'s `[OWNER, ALL_PRIVILEGES]`. Only these helpers know it.
fn membership(group: Uuid, member: Uuid) -> Vec<String> {
    vec![group.to_string(), member.to_string()]
}

fn enforce(
    enforcer: &Enforcer,
    principal: Uuid,
    resource: &str,
    privilege: &Privilege,
) -> Result<bool, UcError> {
    enforcer
        .enforce((principal.to_string(), resource, privilege.as_casbin_str()))
        .map_err(|e| UcError::new(ErrorCode::Internal, format!("Casbin enforce failed: {}", e)))
}

// ── Casbin models ─────────────────────────────────────────────────────────────

/// Which casbin model decides `authorize`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthzModel {
    /// Every grant, OWNER included, covers the object's descendants.
    #[default]
    Cascade,
    /// As upstream Unity Catalog: OWNER covers its own object only; other
    /// grants still cover descendants (actorfield/UnityCatalog#21).
    Upstream,
}

impl AuthzModel {
    fn conf(self) -> &'static str {
        match self {
            // Copied from the Java project, then made to cascade OWNER.
            Self::Cascade => include_str!("../resources/jcasbin_auth_model.conf"),
            Self::Upstream => include_str!("../resources/upstream_auth_model.conf"),
        }
    }
}

impl std::str::FromStr for AuthzModel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cascade" => Ok(Self::Cascade),
            "upstream" => Ok(Self::Upstream),
            _ => Err(format!(
                "unknown authorization model '{s}': expected cascade or upstream"
            )),
        }
    }
}

// ── UcAuthorizer (JCasbin-backed) ─────────────────────────────────────────────

pub struct UcAuthorizer {
    enforcer: Arc<RwLock<Enforcer>>,
}

impl UcAuthorizer {
    /// Initialize with an in-memory adapter (for testing).
    pub async fn new_in_memory(model: AuthzModel) -> Result<Self, UcError> {
        use casbin::{DefaultModel, MemoryAdapter};

        let model = DefaultModel::from_str(model.conf()).await.map_err(|e| {
            UcError::new(
                ErrorCode::Internal,
                format!("Casbin model load failed: {}", e),
            )
        })?;

        let adapter = MemoryAdapter::default();

        let mut enforcer = Enforcer::new(model, adapter).await.map_err(|e| {
            UcError::new(
                ErrorCode::Internal,
                format!("Casbin enforcer init failed: {}", e),
            )
        })?;
        Self::seed_privilege_hierarchy(&mut enforcer).await?;

        Ok(Self {
            enforcer: Arc::new(RwLock::new(enforcer)),
        })
    }

    /// Initialize with a DB-backed adapter so policies survive restarts.
    /// Loads existing policies from `casbin_rule` table on startup.
    pub async fn new_with_db(pool: uc_db::AnyPool, model: AuthzModel) -> Result<Self, UcError> {
        use crate::db_adapter::SqlxAdapter;
        use casbin::DefaultModel;

        let model = DefaultModel::from_str(model.conf()).await.map_err(|e| {
            UcError::new(
                ErrorCode::Internal,
                format!("Casbin model load failed: {}", e),
            )
        })?;

        let adapter = SqlxAdapter::new(pool).await.map_err(|e| {
            UcError::new(
                ErrorCode::Internal,
                format!("Casbin DB adapter init failed: {}", e),
            )
        })?;

        let mut enforcer = Enforcer::new(model, adapter).await.map_err(|e| {
            UcError::new(
                ErrorCode::Internal,
                format!("Casbin enforcer init failed: {}", e),
            )
        })?;
        Self::seed_privilege_hierarchy(&mut enforcer).await?;

        Ok(Self {
            enforcer: Arc::new(RwLock::new(enforcer)),
        })
    }

    /// Seed the `g3` privilege-implication grouping (OWNER -> ALL_PRIVILEGES ->
    /// specifics) from `Privilege::hierarchy_edges()`. Idempotent: the DB
    /// adapter's INSERT-OR-IGNORE means re-seeding on every startup is a no-op,
    /// so the hierarchy lives as data in `casbin_rule` alongside real grants.
    async fn seed_privilege_hierarchy(enforcer: &mut Enforcer) -> Result<(), UcError> {
        for (parent, child) in Privilege::hierarchy_edges() {
            enforcer
                .add_named_grouping_policy("g3", vec![parent.to_string(), child.to_string()])
                .await
                .map_err(|e| {
                    UcError::new(ErrorCode::Internal, format!("Casbin seed g3 failed: {}", e))
                })?;
        }
        Ok(())
    }

    /// Initialize the admin user with OWNER on the metastore.
    pub async fn init_admin(&self, admin_id: Uuid, metastore_id: Uuid) -> Result<(), UcError> {
        self.grant(admin_id, metastore_id, Privilege::Owner).await?;
        Ok(())
    }

    /// Test-only: force a full `save_policy` snapshot through the adapter, so
    /// tests can exercise the write path in isolation.
    #[cfg(test)]
    pub(crate) async fn force_save_policy(&self) -> Result<(), UcError> {
        use casbin::CoreApi;
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .save_policy()
            .await
            .map_err(|e| UcError::new(ErrorCode::Internal, format!("save_policy failed: {}", e)))
    }
}

#[async_trait::async_trait]
impl Authorizer for UcAuthorizer {
    async fn authorize(
        &self,
        principal: Uuid,
        resource: Uuid,
        privilege: Privilege,
    ) -> Result<bool, UcError> {
        let enforcer = self.enforcer.read().await;
        enforce(&enforcer, principal, &resource.to_string(), &privilege)
    }

    async fn owns(&self, principal: Uuid, resource: Uuid) -> Result<bool, UcError> {
        let enforcer = self.enforcer.read().await;
        // Asked of the grants directly rather than through the matcher, so
        // both models agree: an OWNER grant to the principal, or to a group
        // it is in, on the object or one of its ancestors. Each link is a
        // lookup in its role manager; this runs for every denied check
        // under the upstream model.
        let model = enforcer.get_model().get_model();
        let grants = model.get("p").and_then(|p| p.get("p"));
        let links = model.get("g");
        let (Some(grants), Some(members), Some(objects)) = (
            grants,
            links.and_then(|g| g.get("g")),
            links.and_then(|g| g.get("g2")),
        ) else {
            return Ok(false);
        };
        let (members, objects) = (members.rm.read(), objects.rm.read());
        let (principal, resource) = (principal.to_string(), resource.to_string());
        let owner = Privilege::Owner.as_casbin_str();
        Ok(grants.get_policy().iter().any(|row| match row.as_slice() {
            [sub, obj, act, ..] => {
                act == owner
                    && members.has_link(sub, &principal, None)
                    && objects.has_link(&resource, obj, None)
            }
            _ => false,
        }))
    }

    async fn holds_any_each(
        &self,
        principal: Uuid,
        resources: &[Uuid],
        privileges: &[Privilege],
    ) -> Result<Vec<bool>, UcError> {
        let enforcer = self.enforcer.read().await;
        let model = enforcer.get_model().get_model();
        let grants = model.get("p").and_then(|p| p.get("p"));
        let links = model.get("g");
        let (Some(grants), Some(members), Some(objects), Some(implies)) = (
            grants,
            links.and_then(|g| g.get("g")),
            links.and_then(|g| g.get("g2")),
            links.and_then(|g| g.get("g3")),
        ) else {
            return Ok(vec![false; resources.len()]);
        };
        let (members, objects, implies) = (members.rm.read(), objects.rm.read(), implies.rm.read());
        let principal = principal.to_string();
        // The objects the caller holds such a grant on.
        let held: HashSet<&str> = grants
            .get_policy()
            .iter()
            .filter_map(|row| match row.as_slice() {
                [sub, obj, act, ..]
                    if privileges
                        .iter()
                        .any(|p| implies.has_link(act, p.as_casbin_str(), None))
                        && members.has_link(sub, &principal, None) =>
                {
                    Some(obj.as_str())
                }
                _ => None,
            })
            .collect();
        Ok(resources
            .iter()
            .map(|resource| {
                // Up from the object, as far as it or an ancestor is held.
                let mut above = vec![resource.to_string()];
                let mut seen = HashSet::new();
                while let Some(object) = above.pop() {
                    if held.contains(object.as_str()) {
                        return true;
                    }
                    if seen.insert(object.clone()) {
                        above.extend(objects.get_roles(&object, None));
                    }
                }
                false
            })
            .collect())
    }

    async fn under_model(
        &self,
        model: AuthzModel,
        principal: Uuid,
    ) -> Result<Option<Arc<dyn Authorizer>>, UcError> {
        let copy = Self::new_in_memory(model).await?;
        {
            let source = self.enforcer.read().await;
            let mut target = copy.enforcer.write().await;
            let failed = |e: casbin::Error| {
                UcError::new(ErrorCode::Internal, format!("Casbin copy failed: {e}"))
            };
            // Only the grants whose subject covers the principal: no other
            // row can match it, and each check scans every row it holds.
            let principal = principal.to_string();
            let grants = match source
                .get_model()
                .get_model()
                .get("g")
                .and_then(|g| g.get("g"))
            {
                Some(members) => {
                    let members = members.rm.read();
                    source
                        .get_policy()
                        .into_iter()
                        .filter(|row| {
                            row.first()
                                .is_some_and(|sub| members.has_link(sub, &principal, None))
                        })
                        .collect()
                }
                None => Vec::new(),
            };
            target.add_policies(grants).await.map_err(failed)?;
            // `g3` is seeded by `new_in_memory`.
            for kind in ["g", "g2"] {
                target
                    .add_named_grouping_policies(kind, source.get_named_grouping_policy(kind))
                    .await
                    .map_err(failed)?;
            }
        }
        Ok(Some(Arc::new(copy)))
    }

    async fn authorize_any(
        &self,
        principal: Uuid,
        resource: Uuid,
        privileges: &[Privilege],
    ) -> Result<bool, UcError> {
        for p in privileges {
            if self.authorize(principal, resource, p.clone()).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn grant(
        &self,
        principal: Uuid,
        resource: Uuid,
        privilege: Privilege,
    ) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .add_policy(vec![
                principal.to_string(),
                resource.to_string(),
                privilege.as_casbin_str().to_string(),
            ])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin add_policy failed: {}", e),
                )
            })?;
        Ok(())
    }

    async fn revoke(
        &self,
        principal: Uuid,
        resource: Uuid,
        privilege: Privilege,
    ) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .remove_policy(vec![
                principal.to_string(),
                resource.to_string(),
                privilege.as_casbin_str().to_string(),
            ])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove_policy failed: {}", e),
                )
            })?;
        Ok(())
    }

    async fn add_hierarchy_child(&self, parent: Uuid, child: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        // g2 grouping: child inherits permissions of parent
        enforcer
            .add_named_grouping_policy("g2", vec![child.to_string(), parent.to_string()])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin hierarchy failed: {}", e),
                )
            })?;
        Ok(())
    }

    async fn remove_hierarchy_children(&self, resource: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        // Filtered, not `remove_named_grouping_policy`: that removes one exact
        // rule, and `[resource, ""]` never matched the stored
        // `[resource, parent]`, so the link was never removed.
        enforcer
            .remove_filtered_named_grouping_policy("g2", 0, vec![resource.to_string()])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove hierarchy failed: {}", e),
                )
            })?;
        Ok(())
    }

    async fn remove_grants_on_resource(&self, resource: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        // `p = sub, obj, act`: field 1 is the object.
        enforcer
            .remove_filtered_policy(1, vec![resource.to_string()])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove grants failed: {}", e),
                )
            })?;
        Ok(())
    }

    async fn list_privileges(
        &self,
        principal: Uuid,
        resource: Uuid,
    ) -> Result<Vec<Privilege>, UcError> {
        let enforcer = self.enforcer.read().await;
        let policies = enforcer.get_policy();
        // Destructure rather than index: the length check and the accesses were
        // in separate closures, so nothing structural tied them together.
        let principal = principal.to_string();
        let resource = resource.to_string();
        let privs = policies
            .iter()
            .filter_map(|p| match p.as_slice() {
                [subject, object, action, ..] if *subject == principal && *object == resource => {
                    Privilege::from_casbin_str(action)
                }
                _ => None,
            })
            .collect();
        Ok(privs)
    }

    async fn list_grants_on_resource(
        &self,
        resource: Uuid,
    ) -> Result<Vec<(Uuid, Vec<Privilege>)>, UcError> {
        let enforcer = self.enforcer.read().await;
        let policies = enforcer.get_policy();
        let mut map: std::collections::HashMap<Uuid, Vec<Privilege>> =
            std::collections::HashMap::new();
        let resource = resource.to_string();
        for p in policies.iter() {
            let [subject, object, action, ..] = p.as_slice() else {
                continue;
            };
            if *object != resource {
                continue;
            }
            if let (Ok(principal), Some(p_priv)) =
                (subject.parse::<Uuid>(), Privilege::from_casbin_str(action))
            {
                map.entry(principal).or_default().push(p_priv);
            }
        }
        Ok(map.into_iter().collect())
    }

    async fn add_member(&self, group: Uuid, member: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .add_named_grouping_policy("g", membership(group, member))
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin add member failed: {e}"),
                )
            })?;
        Ok(())
    }

    async fn remove_member(&self, group: Uuid, member: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .remove_named_grouping_policy("g", membership(group, member))
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove member failed: {e}"),
                )
            })?;
        Ok(())
    }

    async fn members(&self, group: Uuid) -> Result<Vec<Uuid>, UcError> {
        let enforcer = self.enforcer.read().await;
        let group = group.to_string();
        Ok(enforcer
            .get_named_grouping_policy("g")
            .iter()
            .filter_map(|row| match row.as_slice() {
                [g, member, ..] if *g == group => member.parse().ok(),
                _ => None,
            })
            .collect())
    }

    async fn groups_of(&self, member: Uuid) -> Result<Vec<Uuid>, UcError> {
        let enforcer = self.enforcer.read().await;
        let member = member.to_string();
        Ok(enforcer
            .get_named_grouping_policy("g")
            .iter()
            .filter_map(|row| match row.as_slice() {
                [g, m, ..] if *m == member => g.parse().ok(),
                _ => None,
            })
            .collect())
    }

    async fn remove_group(&self, group: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        let id = group.to_string();
        // Its memberships (`g` field 0 is the group), then its grants (`p`
        // field 0 is the principal).
        enforcer
            .remove_filtered_named_grouping_policy("g", 0, vec![id.clone()])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove group failed: {e}"),
                )
            })?;
        enforcer
            .remove_filtered_policy(0, vec![id])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove group grants failed: {e}"),
                )
            })?;
        Ok(())
    }

    async fn remove_memberships_of(&self, member: Uuid) -> Result<(), UcError> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .remove_filtered_named_grouping_policy("g", 1, vec![member.to_string()])
            .await
            .map_err(|e| {
                UcError::new(
                    ErrorCode::Internal,
                    format!("Casbin remove memberships failed: {e}"),
                )
            })?;
        Ok(())
    }
}

// ── AllowingAuthorizer (auth disabled mode) ───────────────────────────────────

pub struct AllowingAuthorizer;

#[async_trait::async_trait]
impl Authorizer for AllowingAuthorizer {
    async fn authorize(&self, _p: Uuid, _r: Uuid, _priv: Privilege) -> Result<bool, UcError> {
        Ok(true)
    }
    async fn authorize_any(
        &self,
        _p: Uuid,
        _r: Uuid,
        _privs: &[Privilege],
    ) -> Result<bool, UcError> {
        Ok(true)
    }
    async fn holds_any_each(
        &self,
        _p: Uuid,
        resources: &[Uuid],
        _privs: &[Privilege],
    ) -> Result<Vec<bool>, UcError> {
        Ok(vec![true; resources.len()])
    }
    async fn owns(&self, _p: Uuid, _r: Uuid) -> Result<bool, UcError> {
        Ok(true)
    }
    async fn under_model(
        &self,
        _m: AuthzModel,
        _p: Uuid,
    ) -> Result<Option<Arc<dyn Authorizer>>, UcError> {
        Ok(None)
    }
    async fn grant(&self, _p: Uuid, _r: Uuid, _priv: Privilege) -> Result<(), UcError> {
        Ok(())
    }
    async fn revoke(&self, _p: Uuid, _r: Uuid, _priv: Privilege) -> Result<(), UcError> {
        Ok(())
    }
    async fn add_hierarchy_child(&self, _parent: Uuid, _child: Uuid) -> Result<(), UcError> {
        Ok(())
    }
    async fn remove_hierarchy_children(&self, _r: Uuid) -> Result<(), UcError> {
        Ok(())
    }
    async fn remove_grants_on_resource(&self, _r: Uuid) -> Result<(), UcError> {
        Ok(())
    }
    // No-auth mode has no policy data — return empty rather than fabricating OWNER grants
    async fn list_privileges(&self, _p: Uuid, _r: Uuid) -> Result<Vec<Privilege>, UcError> {
        Ok(vec![])
    }
    async fn list_grants_on_resource(
        &self,
        _r: Uuid,
    ) -> Result<Vec<(Uuid, Vec<Privilege>)>, UcError> {
        Ok(vec![])
    }
    async fn add_member(&self, _g: Uuid, _m: Uuid) -> Result<(), UcError> {
        Ok(())
    }
    async fn remove_member(&self, _g: Uuid, _m: Uuid) -> Result<(), UcError> {
        Ok(())
    }
    async fn members(&self, _g: Uuid) -> Result<Vec<Uuid>, UcError> {
        Ok(vec![])
    }
    async fn groups_of(&self, _m: Uuid) -> Result<Vec<Uuid>, UcError> {
        Ok(vec![])
    }
    async fn remove_group(&self, _g: Uuid) -> Result<(), UcError> {
        Ok(())
    }
    async fn remove_memberships_of(&self, _m: Uuid) -> Result<(), UcError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    // Tests panic on purpose; see the note in the crate-level modules.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;

    /// The batch check lists use says what the one-at-a-time checks say, for
    /// every grant it could meet.
    #[tokio::test]
    async fn holds_any_each_agrees_with_one_at_a_time() {
        let mut privileges = vec![
            Privilege::Owner,
            Privilege::AllPrivileges,
            Privilege::Manage,
        ];
        privileges.extend(Privilege::specific().iter().cloned());
        let asked = [
            [Privilege::Select, Privilege::Manage],
            [Privilege::UseSchema, Privilege::Manage],
            [Privilege::Execute, Privilege::Manage],
        ];
        for model in [AuthzModel::Cascade, AuthzModel::Upstream] {
            for granted in &privileges {
                let auth = UcAuthorizer::new_in_memory(model).await.unwrap();
                let [user, group, member, stranger] = std::array::from_fn(|_| Uuid::now_v7());
                auth.add_member(group, member).await.unwrap();
                // Two catalogs, each with a schema and a table.
                let tree: [Uuid; 7] = std::array::from_fn(|_| Uuid::now_v7());
                let [meta, cat, sch, table, cat2, sch2, table2] = tree;
                for (parent, child) in [
                    (meta, cat),
                    (cat, sch),
                    (sch, table),
                    (meta, cat2),
                    (cat2, sch2),
                    (sch2, table2),
                ] {
                    auth.add_hierarchy_child(parent, child).await.unwrap();
                }
                // The grant on each level in turn, to a user and to a group.
                for on in [meta, cat, sch, table] {
                    for to in [user, group] {
                        auth.grant(to, on, granted.clone()).await.unwrap();
                    }
                    for who in [user, group, member, stranger] {
                        for any in &asked {
                            let each = auth.holds_any_each(who, &tree, any).await.unwrap();
                            for (resource, got) in tree.into_iter().zip(each) {
                                let one = auth.authorize_any(who, resource, any).await.unwrap()
                                    || (model == AuthzModel::Upstream
                                        && auth.owns(who, resource).await.unwrap());
                                assert_eq!(got, one, "{model:?} {granted:?} {any:?}");
                            }
                        }
                    }
                    for to in [user, group] {
                        auth.revoke(to, on, granted.clone()).await.unwrap();
                    }
                }
            }
        }
    }

    // ── AllowingAuthorizer ────────────────────────────────────────────────────

    #[tokio::test]
    async fn allowing_authorizer_always_permits() {
        let auth = AllowingAuthorizer;
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        assert!(auth.authorize(p, r, Privilege::Owner).await.unwrap());
        assert!(auth
            .authorize_any(p, r, &[Privilege::Select, Privilege::Modify])
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn allowing_authorizer_grant_revoke_are_noops() {
        let auth = AllowingAuthorizer;
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        // should not error
        auth.grant(p, r, Privilege::Owner).await.unwrap();
        auth.revoke(p, r, Privilege::Owner).await.unwrap();
    }

    #[tokio::test]
    async fn allowing_authorizer_hierarchy_noops() {
        let auth = AllowingAuthorizer;
        let parent = Uuid::now_v7();
        let child = Uuid::now_v7();
        auth.add_hierarchy_child(parent, child).await.unwrap();
        auth.remove_hierarchy_children(parent).await.unwrap();
    }

    #[tokio::test]
    async fn allowing_authorizer_list_returns_empty() {
        let auth = AllowingAuthorizer;
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        let privs = auth.list_privileges(p, r).await.unwrap();
        assert!(
            privs.is_empty(),
            "no-auth mode should return empty privilege list"
        );
        let grants = auth.list_grants_on_resource(r).await.unwrap();
        assert!(grants.is_empty());
    }

    // ── init_admin ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn init_admin_grants_owner_on_metastore() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let admin = Uuid::now_v7();
        let metastore = Uuid::now_v7();

        auth.init_admin(admin, metastore).await.unwrap();

        assert!(
            auth.authorize(admin, metastore, Privilege::Owner)
                .await
                .unwrap(),
            "init_admin must grant Owner privilege on the metastore"
        );
    }

    #[tokio::test]
    async fn init_admin_allows_create_catalog_via_authorize_any() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let admin = Uuid::now_v7();
        let metastore = Uuid::now_v7();
        auth.init_admin(admin, metastore).await.unwrap();

        // Owner implies CreateCatalog in the casbin model
        let allowed = auth
            .authorize_any(
                admin,
                metastore,
                &[Privilege::CreateCatalog, Privilege::Owner],
            )
            .await
            .unwrap();
        assert!(allowed);
    }

    // ── UcAuthorizer in-memory ────────────────────────────────────────────────

    #[tokio::test]
    async fn uc_authorizer_grant_and_check() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let principal = Uuid::now_v7();
        let resource = Uuid::now_v7();

        // Initially not authorised
        assert!(!auth
            .authorize(principal, resource, Privilege::Select)
            .await
            .unwrap());

        // Grant then check
        auth.grant(principal, resource, Privilege::Select)
            .await
            .unwrap();
        assert!(auth
            .authorize(principal, resource, Privilege::Select)
            .await
            .unwrap());

        // Different privilege still not granted
        assert!(!auth
            .authorize(principal, resource, Privilege::Modify)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn a_grant_to_a_group_authorizes_its_members_while_they_are_members() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let (group, ann, bob) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let (schema, table) = (Uuid::now_v7(), Uuid::now_v7());
        auth.add_hierarchy_child(schema, table).await.unwrap();
        auth.grant(group, schema, Privilege::Select).await.unwrap();
        let can_read = |who| {
            let auth = &auth;
            async move { auth.authorize(who, table, Privilege::Select).await.unwrap() }
        };

        assert!(!can_read(ann).await, "not a member yet");
        auth.add_member(group, ann).await.unwrap();
        assert!(can_read(ann).await, "through the group, and the hierarchy");
        assert!(!can_read(bob).await, "bob is not a member");
        assert!(
            !auth.authorize(ann, table, Privilege::Modify).await.unwrap(),
            "only what the group was granted"
        );
        assert_eq!(auth.members(group).await.unwrap(), [ann]);
        assert_eq!(auth.groups_of(ann).await.unwrap(), [group]);
        assert!(auth.groups_of(bob).await.unwrap().is_empty());

        auth.remove_member(group, ann).await.unwrap();
        assert!(!can_read(ann).await, "removal takes effect at once");
        assert!(auth.members(group).await.unwrap().is_empty());
        assert!(auth.groups_of(ann).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn removing_a_group_or_a_user_removes_their_links() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let (group, ann, bob, resource) = (
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
        );
        auth.grant(group, resource, Privilege::Select)
            .await
            .unwrap();
        auth.add_member(group, ann).await.unwrap();
        auth.add_member(group, bob).await.unwrap();

        auth.remove_memberships_of(bob).await.unwrap();
        assert_eq!(auth.members(group).await.unwrap(), [ann]);

        auth.remove_group(group).await.unwrap();
        assert!(auth.members(group).await.unwrap().is_empty());
        assert!(
            auth.list_grants_on_resource(resource)
                .await
                .unwrap()
                .is_empty(),
            "the group's grants go with it"
        );
        assert!(!auth
            .authorize(ann, resource, Privilege::Select)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn uc_authorizer_revoke() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p, r, Privilege::Owner).await.unwrap();
        assert!(auth.authorize(p, r, Privilege::Owner).await.unwrap());
        auth.revoke(p, r, Privilege::Owner).await.unwrap();
        assert!(!auth.authorize(p, r, Privilege::Owner).await.unwrap());
    }

    #[tokio::test]
    async fn uc_authorizer_authorize_any() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p, r, Privilege::Select).await.unwrap();
        // authorize_any with Select in list → true
        assert!(auth
            .authorize_any(p, r, &[Privilege::Select, Privilege::Modify])
            .await
            .unwrap());
        // authorize_any with only Modify → false
        assert!(!auth
            .authorize_any(p, r, &[Privilege::Modify])
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn uc_authorizer_list_privileges() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p, r, Privilege::Select).await.unwrap();
        auth.grant(p, r, Privilege::Modify).await.unwrap();
        let privs = auth.list_privileges(p, r).await.unwrap();
        assert!(privs.contains(&Privilege::Select));
        assert!(privs.contains(&Privilege::Modify));
        assert_eq!(privs.len(), 2);
    }

    #[tokio::test]
    async fn uc_authorizer_list_grants_on_resource() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p1 = Uuid::now_v7();
        let p2 = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p1, r, Privilege::Owner).await.unwrap();
        auth.grant(p2, r, Privilege::Select).await.unwrap();
        let grants = auth.list_grants_on_resource(r).await.unwrap();
        assert_eq!(grants.len(), 2);
    }

    #[tokio::test]
    async fn uc_authorizer_hierarchy() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let parent = Uuid::now_v7();
        let child = Uuid::now_v7();
        // Should not error
        auth.add_hierarchy_child(parent, child).await.unwrap();
        auth.remove_hierarchy_children(parent).await.unwrap();
    }

    // ── Privilege hierarchy (g3): implication ─────────────────────────────────

    #[tokio::test]
    async fn owner_implies_all_specific_privileges() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p, r, Privilege::Owner).await.unwrap();
        for req in [
            Privilege::Select,
            Privilege::Modify,
            Privilege::ReadVolume,
            Privilege::WriteVolume,
            Privilege::WriteFiles,
            Privilege::UseSchema,
            Privilege::CreateTable,
        ] {
            assert!(
                auth.authorize(p, r, req.clone()).await.unwrap(),
                "OWNER must imply {:?}",
                req
            );
        }
    }

    #[tokio::test]
    async fn all_privileges_implies_specifics_but_not_owner() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p, r, Privilege::AllPrivileges).await.unwrap();
        assert!(auth.authorize(p, r, Privilege::Select).await.unwrap());
        assert!(auth.authorize(p, r, Privilege::Modify).await.unwrap());
        // ALL_PRIVILEGES is not OWNER -- it confers no grant-management authority.
        assert!(!auth.authorize(p, r, Privilege::Owner).await.unwrap());
    }

    #[tokio::test]
    async fn specific_grant_does_not_imply_others() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let p = Uuid::now_v7();
        let r = Uuid::now_v7();
        auth.grant(p, r, Privilege::Select).await.unwrap();
        assert!(auth.authorize(p, r, Privilege::Select).await.unwrap());
        assert!(!auth.authorize(p, r, Privilege::Modify).await.unwrap());
        assert!(!auth.authorize(p, r, Privilege::Owner).await.unwrap());
    }

    // ── Object hierarchy (g2): cascade + direction ────────────────────────────

    #[tokio::test]
    async fn owner_cascades_down_object_hierarchy() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let user = Uuid::now_v7();
        let catalog = Uuid::now_v7();
        let schema = Uuid::now_v7();
        let table = Uuid::now_v7();
        auth.add_hierarchy_child(catalog, schema).await.unwrap();
        auth.add_hierarchy_child(schema, table).await.unwrap();
        auth.grant(user, catalog, Privilege::Owner).await.unwrap();
        // OWNER on the catalog cascades to schema + table, implying specifics.
        assert!(auth
            .authorize(user, schema, Privilege::Owner)
            .await
            .unwrap());
        assert!(auth
            .authorize(user, table, Privilege::Select)
            .await
            .unwrap());
        assert!(auth
            .authorize(user, table, Privilege::Modify)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn grant_on_parent_covers_child_not_upward() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let schema = Uuid::now_v7();
        let table = Uuid::now_v7();
        auth.add_hierarchy_child(schema, table).await.unwrap();
        // SELECT on the schema covers the child table (downward inheritance).
        let owner = Uuid::now_v7();
        auth.grant(owner, schema, Privilege::Select).await.unwrap();
        assert!(auth
            .authorize(owner, table, Privilege::Select)
            .await
            .unwrap());
        // A grant on the child must NOT leak upward to the parent.
        let other = Uuid::now_v7();
        auth.grant(other, table, Privilege::Select).await.unwrap();
        assert!(!auth
            .authorize(other, schema, Privilege::Select)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn remove_hierarchy_children_unlinks_resource_from_parent() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let user = Uuid::now_v7();
        let schema = Uuid::now_v7();
        let table = Uuid::now_v7();
        let sibling = Uuid::now_v7();
        auth.add_hierarchy_child(schema, table).await.unwrap();
        auth.add_hierarchy_child(schema, sibling).await.unwrap();
        auth.grant(user, schema, Privilege::Select).await.unwrap();
        assert!(auth
            .authorize(user, table, Privilege::Select)
            .await
            .unwrap());

        auth.remove_hierarchy_children(table).await.unwrap();
        // The removed child no longer inherits from the schema ...
        assert!(!auth
            .authorize(user, table, Privilege::Select)
            .await
            .unwrap());
        // ... and its sibling's link is untouched.
        assert!(auth
            .authorize(user, sibling, Privilege::Select)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn remove_grants_on_resource_drops_only_that_resources_rows() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let (p1, p2) = (Uuid::now_v7(), Uuid::now_v7());
        let (gone, kept) = (Uuid::now_v7(), Uuid::now_v7());
        auth.grant(p1, gone, Privilege::Owner).await.unwrap();
        auth.grant(p2, gone, Privilege::Select).await.unwrap();
        auth.grant(p1, kept, Privilege::Select).await.unwrap();

        auth.remove_grants_on_resource(gone).await.unwrap();
        assert!(auth.list_grants_on_resource(gone).await.unwrap().is_empty());
        assert!(!auth.authorize(p1, gone, Privilege::Owner).await.unwrap());
        assert!(auth.authorize(p1, kept, Privilege::Select).await.unwrap());
        // The g3 privilege hierarchy (also casbin rows) survives.
        auth.grant(p2, kept, Privilege::Owner).await.unwrap();
        assert!(auth.authorize(p2, kept, Privilege::Modify).await.unwrap());
    }

    #[tokio::test]
    async fn owner_implies_manage_but_all_privileges_does_not() {
        let auth = UcAuthorizer::new_in_memory(AuthzModel::Cascade)
            .await
            .unwrap();
        let (owner, all, mgr) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let r = Uuid::now_v7();
        auth.grant(owner, r, Privilege::Owner).await.unwrap();
        auth.grant(all, r, Privilege::AllPrivileges).await.unwrap();
        auth.grant(mgr, r, Privilege::Manage).await.unwrap();
        assert!(auth.authorize(owner, r, Privilege::Manage).await.unwrap());
        assert!(!auth.authorize(all, r, Privilege::Manage).await.unwrap());
        // MANAGE confers no data access and is not OWNER.
        assert!(!auth.authorize(mgr, r, Privilege::Select).await.unwrap());
        assert!(!auth.authorize(mgr, r, Privilege::Owner).await.unwrap());
    }

    // ── Upstream model: OWNER on its own object only ──────────────────────────

    /// catalog -> schema -> table, under `model`.
    async fn hierarchy(model: AuthzModel) -> (UcAuthorizer, Uuid, Uuid, Uuid) {
        let auth = UcAuthorizer::new_in_memory(model).await.unwrap();
        let (catalog, schema, table) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        auth.add_hierarchy_child(catalog, schema).await.unwrap();
        auth.add_hierarchy_child(schema, table).await.unwrap();
        (auth, catalog, schema, table)
    }

    #[tokio::test]
    async fn upstream_owner_does_not_cascade_but_owns_does() {
        let (auth, _, schema, table) = hierarchy(AuthzModel::Upstream).await;
        let user = Uuid::now_v7();
        auth.grant(user, schema, Privilege::Owner).await.unwrap();

        assert!(auth
            .authorize(user, schema, Privilege::Owner)
            .await
            .unwrap());
        assert!(auth
            .authorize(user, schema, Privilege::Select)
            .await
            .unwrap());
        assert!(!auth.authorize(user, table, Privilege::Owner).await.unwrap());
        assert!(!auth
            .authorize(user, table, Privilege::Select)
            .await
            .unwrap());
        assert!(auth.owns(user, table).await.unwrap());
        assert!(auth.owns(user, schema).await.unwrap());
    }

    #[tokio::test]
    async fn upstream_owner_implies_privileges_on_its_object() {
        let (auth, _, _, table) = hierarchy(AuthzModel::Upstream).await;
        let user = Uuid::now_v7();
        auth.grant(user, table, Privilege::Owner).await.unwrap();
        for req in [Privilege::Select, Privilege::Modify, Privilege::Manage] {
            assert!(
                auth.authorize(user, table, req.clone()).await.unwrap(),
                "{req:?}"
            );
        }
    }

    #[tokio::test]
    async fn upstream_other_grants_still_cascade() {
        let (auth, catalog, schema, table) = hierarchy(AuthzModel::Upstream).await;
        let (user, admin) = (Uuid::now_v7(), Uuid::now_v7());
        auth.grant(user, schema, Privilege::Select).await.unwrap();
        auth.grant(admin, catalog, Privilege::AllPrivileges)
            .await
            .unwrap();

        assert!(auth
            .authorize(user, table, Privilege::Select)
            .await
            .unwrap());
        assert!(!auth
            .authorize(user, catalog, Privilege::Select)
            .await
            .unwrap());
        assert!(auth
            .authorize(admin, table, Privilege::Modify)
            .await
            .unwrap());
        assert!(!auth
            .authorize(admin, table, Privilege::Owner)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn upstream_grants_to_a_group_reach_its_members() {
        let (auth, _, schema, table) = hierarchy(AuthzModel::Upstream).await;
        let (readers, owners, ann) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        auth.grant(readers, schema, Privilege::Select)
            .await
            .unwrap();
        auth.grant(owners, schema, Privilege::Owner).await.unwrap();
        auth.add_member(readers, ann).await.unwrap();
        auth.add_member(owners, ann).await.unwrap();

        assert!(auth.authorize(ann, table, Privilege::Select).await.unwrap());
        assert!(auth.authorize(ann, schema, Privilege::Owner).await.unwrap());
        assert!(!auth.authorize(ann, table, Privilege::Owner).await.unwrap());
        assert!(auth.owns(ann, table).await.unwrap());
    }

    #[tokio::test]
    async fn owns_is_the_same_under_both_models() {
        for model in [AuthzModel::Cascade, AuthzModel::Upstream] {
            let (auth, catalog, schema, table) = hierarchy(model).await;
            let (owner, reader, group, member) = (
                Uuid::now_v7(),
                Uuid::now_v7(),
                Uuid::now_v7(),
                Uuid::now_v7(),
            );
            auth.grant(owner, catalog, Privilege::Owner).await.unwrap();
            auth.grant(reader, catalog, Privilege::AllPrivileges)
                .await
                .unwrap();
            auth.grant(group, schema, Privilege::Owner).await.unwrap();
            auth.add_member(group, member).await.unwrap();

            for object in [catalog, schema, table] {
                assert!(auth.owns(owner, object).await.unwrap(), "{model:?}");
                assert!(!auth.owns(reader, object).await.unwrap(), "{model:?}");
            }
            assert!(!auth.owns(member, catalog).await.unwrap(), "{model:?}");
            assert!(auth.owns(member, schema).await.unwrap(), "{model:?}");
            assert!(auth.owns(member, table).await.unwrap(), "{model:?}");
        }
    }

    #[tokio::test]
    async fn under_model_copies_the_policy_into_the_other_model() {
        let (auth, _, schema, table) = hierarchy(AuthzModel::Cascade).await;
        let (group, ann) = (Uuid::now_v7(), Uuid::now_v7());
        auth.grant(group, schema, Privilege::Owner).await.unwrap();
        auth.add_member(group, ann).await.unwrap();
        assert!(auth.authorize(ann, table, Privilege::Select).await.unwrap());

        let upstream = auth
            .under_model(AuthzModel::Upstream, ann)
            .await
            .unwrap()
            .unwrap();
        assert!(upstream
            .authorize(ann, schema, Privilege::Select)
            .await
            .unwrap());
        assert!(!upstream
            .authorize(ann, table, Privilege::Select)
            .await
            .unwrap());
        assert!(upstream.owns(ann, table).await.unwrap());
        // A copy: changing it leaves the original alone.
        upstream.remove_member(group, ann).await.unwrap();
        assert!(auth.authorize(ann, table, Privilege::Select).await.unwrap());
        // A copy for someone else holds none of the group's grants.
        let other = auth
            .under_model(AuthzModel::Upstream, Uuid::now_v7())
            .await
            .unwrap()
            .unwrap();
        assert!(!other
            .authorize(ann, schema, Privilege::Select)
            .await
            .unwrap());
        assert!(!other.owns(ann, schema).await.unwrap());
        assert!(AllowingAuthorizer
            .under_model(AuthzModel::Upstream, ann)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn under_model_for_a_user_answers_as_the_whole_policy() {
        // ann is in inner, inner is in outer; outer owns the catalog.
        let [ann, inner, outer, bob, catalog, schema, table] = [(); 7].map(|_| Uuid::now_v7());
        let objects = [catalog, schema, table];
        let build = |model| async move {
            let auth = UcAuthorizer::new_in_memory(model).await.unwrap();
            auth.add_hierarchy_child(catalog, schema).await.unwrap();
            auth.add_hierarchy_child(schema, table).await.unwrap();
            auth.add_member(outer, inner).await.unwrap();
            auth.add_member(inner, ann).await.unwrap();
            auth.grant(outer, catalog, Privilege::Owner).await.unwrap();
            auth.grant(inner, schema, Privilege::Select).await.unwrap();
            auth.grant(ann, table, Privilege::Modify).await.unwrap();
            auth.grant(bob, schema, Privilege::Owner).await.unwrap();
            auth
        };
        let upstream = build(AuthzModel::Upstream).await;
        let copy = build(AuthzModel::Cascade)
            .await
            .under_model(AuthzModel::Upstream, ann)
            .await
            .unwrap()
            .unwrap();
        for object in objects {
            assert_eq!(
                copy.owns(ann, object).await.unwrap(),
                upstream.owns(ann, object).await.unwrap()
            );
            for privilege in [
                Privilege::Owner,
                Privilege::Select,
                Privilege::Modify,
                Privilege::UseSchema,
            ] {
                assert_eq!(
                    copy.authorize(ann, object, privilege.clone())
                        .await
                        .unwrap(),
                    upstream
                        .authorize(ann, object, privilege.clone())
                        .await
                        .unwrap(),
                    "{object} {privilege:?}"
                );
            }
        }
    }

    #[test]
    fn authz_model_parses_its_names_only() {
        assert_eq!("cascade".parse(), Ok(AuthzModel::Cascade));
        assert_eq!("upstream".parse(), Ok(AuthzModel::Upstream));
        assert!("Upstream".parse::<AuthzModel>().is_err());
        assert_eq!(AuthzModel::default(), AuthzModel::Cascade);
    }

    // ── ABAC capability ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn casbin_engine_supports_abac_attributes() {
        // The casbin engine UC already uses evaluates attribute-based matchers
        // natively (no feature flag / dependency change): future ABAC rules
        // (governed tags, ownership conditions) are additive on top of the RBAC
        // model, not a re-architecture. This proves the capability in isolation.
        use casbin::{DefaultModel, MemoryAdapter};
        use serde::Serialize;

        let abac = "\
[request_definition]
r = sub, obj

[policy_definition]
p = sub, obj

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == r.obj.owner
";
        let model = DefaultModel::from_str(abac).await.unwrap();
        let enforcer = Enforcer::new(model, MemoryAdapter::default())
            .await
            .unwrap();

        #[derive(Serialize, Hash)]
        struct Resource<'a> {
            owner: &'a str,
        }

        // Attribute match: caller == resource.owner -> allowed; else denied.
        assert!(enforcer
            .enforce(("alice", Resource { owner: "alice" }))
            .unwrap());
        assert!(!enforcer
            .enforce(("alice", Resource { owner: "bob" }))
            .unwrap());
    }
}
