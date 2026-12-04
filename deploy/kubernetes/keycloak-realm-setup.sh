#!/bin/bash
# Second factor and account settings for the bundled Keycloak realm, step 8
# of deploy/kubernetes/README.md (ADR-0060 decision 6). It runs INSIDE the
# Keycloak container, which has kcadm.sh and the bootstrap admin credentials
# in its environment:
#
#   kubectl -n zeroray-idp exec -i deploy/zeroray-keycloak -- bash -s < keycloak-realm-setup.sh
#
# Safe to run again; every step checks what is already there. Needs
# Keycloak 26.4 or later ("Condition - credential"). Environment:
#   REALM          realm name (default zeroray-dev, the test realm)
#   SECOND_FACTOR  webauthn (default: security key such as a YubiKey first,
#                  authenticator app as the alternative) or totp (the other
#                  way round)
#
# The realm part is the same as keycloak_realm_mfa in
# deploy/single-node/install.sh (FR-IDN-04); keep the two aligned:
#   - security key (WebAuthn, amr "hwk") next to TOTP (amr "otp");
#   - a second factor on every login: a login that used none runs the setup
#     subflow, which makes the user enrol the default factor (or, with the
#     realm role zeroray-totp, an authenticator app; with TOTP as the
#     default, zeroray-security-key enrols a key) before it completes;
#   - no password grant: the realm's direct grant flow only denies, and no
#     client allows direct access grants;
#   - cross-platform keys (a YubiKey), no PIN (user verification
#     discouraged); users may delete their own credentials;
#   - every user holds the realm's default roles (account console).
# Added here for the manual installation:
#   - the group zeroray-policy-admins with alice in it, for the Policy
#     Administrator role mapping (step 9);
#   - the admin console logs in on the port-forward (master realm frontend
#     URL http://localhost:8080).
set -eu   # no pipefail: lookups pipe through grep, which may find nothing

REALM=${REALM:-zeroray-dev}
SECOND_FACTOR=${SECOND_FACTOR:-webauthn}
[[ "$SECOND_FACTOR" == webauthn || "$SECOND_FACTOR" == totp ]] || { echo "SECOND_FACTOR must be webauthn or totp" >&2; exit 1; }

c=$(mktemp)
trap 'rm -f "$c"' EXIT
k() { /opt/keycloak/bin/kcadm.sh "$@" --config "$c"; }
say() { printf 'keycloak-realm-setup: %s\n' "$*"; }

k config credentials --server http://localhost:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
R=(-r "$REALM")

# Checked before any change: a client with its own flow bindings would bypass
# the realm's browser or direct grant flow and with them the second factor
# setup subflow and the password grant denial set up below.
# (The client list and --fields drop the bindings, so each client is read whole.)
over=""
for cid in $(k get clients "${R[@]}" --fields id --format csv --noquotes); do
  k get "clients/$cid" "${R[@]}" | grep -A3 '"authenticationFlowBindingOverrides"' | grep -qE '"(browser|direct_grant)" *:' \
    && over="$over $(k get "clients/$cid" "${R[@]}" --fields clientId --format csv --noquotes)"
done
[[ -z "$over" ]] || { echo "a client has its own browser or direct grant flow binding (Clients > client > Advanced > Authentication flow overrides):$over; remove it first" >&2; exit 1; }

say "admin console on the port-forward (master realm frontend URL)"
k update realms/master -s attributes.frontendUrl=http://localhost:8080

say "group zeroray-policy-admins"
gid=$(k get groups "${R[@]}" -q search=zeroray-policy-admins --fields id,name --format csv --noquotes \
  | grep ',zeroray-policy-admins$' | cut -d, -f1 || true)
[[ -n "$gid" ]] || gid=$(k create groups "${R[@]}" -s name=zeroray-policy-admins -i)
alice=$(k get users "${R[@]}" -q username=alice -q exact=true --fields id --format csv --noquotes || true)
if [[ -n "$alice" ]]; then
  k update "users/$alice/groups/$gid" "${R[@]}" -s realm="$REALM" -s userId="$alice" -s groupId="$gid" -n
fi

say "second factor ($SECOND_FACTOR first), setup subflow, password grant denied, default roles"
# Second-factor enrolment is driven by the browser flow (setup subflow
# below), not by default required actions: a default action is set only on
# user creation, while the flow also catches a user who has removed every
# second factor.
for a in "webauthn-register:Webauthn Register" "CONFIGURE_TOTP:Configure OTP" "UPDATE_PASSWORD:Update Password" "delete_credential:Delete Credential"; do
  id=${a%%:*} name=${a#*:} default=false
  k get "authentication/required-actions/$id" "${R[@]}" >/dev/null 2>&1 \
    || k create authentication/register-required-action "${R[@]}" -s providerId="$id" -s name="$name"
  k update "authentication/required-actions/$id" "${R[@]}" -s alias="$id" -s providerId="$id" -s name="$name" \
    -s enabled=true -s defaultAction="$default"
done
F="authentication/flows/zeroray%20browser%20otp/executions"
ex() { k get "$F" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ",$1\$" | cut -d, -f1; }
[[ -n "$(ex webauthn-authenticator)" ]] || k create "$F/execution" "${R[@]}" -s provider=webauthn-authenticator
wid=$(ex webauthn-authenticator)
k get "$F" "${R[@]}" --fields providerId,authenticationConfig --format csv --noquotes \
  | grep -q '^webauthn-authenticator,.\+' \
  || k create "authentication/executions/$wid/config" "${R[@]}" -s alias="amr hwk" \
       -s 'config."default.reference.value"=hwk' -s 'config."default.reference.maxAge"=36000'
# The alternative with the lower priority is the one a user with a single
# second factor is guided to; a user with both may be asked for the one
# registered first, and "Try another way" offers the other. Updating a
# requirement without a priority reorders the flow.
otp_prio=10 webauthn_prio=20
[[ "$SECOND_FACTOR" != webauthn ]] || { otp_prio=20 webauthn_prio=10; }
k update "$F" "${R[@]}" -b "{\"id\":\"$(ex conditional-user-configured)\",\"requirement\":\"REQUIRED\",\"priority\":0}"
k update "$F" "${R[@]}" -b "{\"id\":\"$(ex auth-otp-form)\",\"requirement\":\"ALTERNATIVE\",\"priority\":$otp_prio}"
k update "$F" "${R[@]}" -b "{\"id\":\"$wid\",\"requirement\":\"ALTERNATIVE\",\"priority\":$webauthn_prio}"
# The subflow above runs only for users who have a second factor
# (conditional-user-configured), so a user without one, a new user or one who
# deleted their only key, would finish the login with the password alone.
# The setup subflow runs when no second factor was used in this login and
# makes the user set one up before the login completes: a REQUIRED
# authenticator the user has not configured adds its required action. The
# default factor is FIRST; users with the alternative role (zeroray-totp
# when FIRST is webauthn, zeroray-security-key when it is totp) set up the
# other one, for example a user without a security key.
P="authentication/flows/zeroray%20browser%20forms/executions"
pex() { k get "$P" "${R[@]}" --fields id,displayName,level --format csv --noquotes | grep ",$1,$2\$" | cut -d, -f1; }
k update "$P" "${R[@]}" -b "{\"id\":\"$(pex 'zeroray browser otp' 0)\",\"requirement\":\"CONDITIONAL\",\"priority\":20}"
k get roles/zeroray-totp "${R[@]}" >/dev/null 2>&1 || k create roles "${R[@]}" -s name=zeroray-totp \
  -s 'description=Sets up an authenticator app (TOTP) instead of a security key when security keys are the default.'
k get roles/zeroray-security-key "${R[@]}" >/dev/null 2>&1 || k create roles "${R[@]}" -s name=zeroray-security-key \
  -s 'description=Sets up a security key instead of an authenticator app when TOTP is the default.'
alt_role=zeroray-totp default_auth=webauthn-authenticator alt_auth=auth-otp-form default_ref=hwk alt_ref=otp
[[ "$SECOND_FACTOR" == webauthn ]] || { alt_role=zeroray-security-key default_auth=auth-otp-form alt_auth=webauthn-authenticator default_ref=otp alt_ref=hwk; }
# subflow PARENT_URL ALIAS PRIORITY: a CONDITIONAL basic subflow.
subflow() {
  local id; id=$(k get "$1" "${R[@]}" --fields id,displayName --format csv --noquotes | grep ",$2\$" | cut -d, -f1)
  [[ -n "$id" ]] || { k create "$1/flow" "${R[@]}" -s alias="$2" -s type=basic-flow -s provider=registration-page-form >/dev/null
    id=$(k get "$1" "${R[@]}" --fields id,displayName --format csv --noquotes | grep ",$2\$" | cut -d, -f1); }
  k update "$1" "${R[@]}" -b "{\"id\":\"$id\",\"requirement\":\"CONDITIONAL\",\"priority\":$3}"
}
# step FLOW_URL PROVIDER PRIORITY [CONFIG_ALIAS CONFIG_JSON]: a REQUIRED execution,
# other authenticators in the flow removed, its config kept up to date.
step() {
  local id cfg
  id=$(k get "$1" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ",$2\$" | cut -d, -f1)
  [[ -n "$id" ]] || { k create "$1/execution" "${R[@]}" -s provider="$2" >/dev/null
    id=$(k get "$1" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ",$2\$" | cut -d, -f1); }
  k update "$1" "${R[@]}" -b "{\"id\":\"$id\",\"requirement\":\"REQUIRED\",\"priority\":$3}"
  [[ -n "${4:-}" ]] || return 0
  cfg=$(k get "$1" "${R[@]}" --fields providerId,authenticationConfig --format csv --noquotes | grep "^$2," | cut -d, -f2)
  if [[ -n "$cfg" ]]; then k update "authentication/config/$cfg" "${R[@]}" -b "{\"id\":\"$cfg\",\"alias\":\"$4\",\"config\":$5}"
  else k create "authentication/executions/$id/config" "${R[@]}" -b "{\"alias\":\"$4\",\"config\":$5}" >/dev/null; fi
}
# auth FLOW_URL PROVIDER: the flow's one authenticator.
auth() {
  local x others
  # The wanted factor first: deleting the other one first would leave the
  # subflow as condition plus Allow access for a moment, and a password-only
  # login then would get the factor's amr value (fail open).
  step "$1" "$2" 10
  others=$(k get "$1" "${R[@]}" --fields id,providerId --format csv --noquotes | grep -E ',(webauthn-authenticator|auth-otp-form)$' | grep -v ",$2\$" | cut -d, -f1 || true)
  [[ -n "$others" ]] || return 0
  # A factor swap: Allow access goes before the old factor, so it never
  # follows the wrong factor or stands alone; the allow-access step below
  # adds it again with the new factor's amr value (issue #169).
  for x in $(k get "$1" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ',allow-access-authenticator$' | cut -d, -f1 || true); do
    k delete "authentication/executions/$x" "${R[@]}"
  done
  for x in $others; do
    k delete "authentication/executions/$x" "${R[@]}"
  done
}
S="zeroray browser second factor setup"
subflow "$P" "$S" 30
FS="authentication/flows/zeroray%20browser%20second%20factor%20setup/executions"
step "$FS" conditional-credential 0 "no second factor used" '{"credentials":"otp##webauthn","included":"false"}'
subflow "$FS" "zeroray second factor setup default" 10
subflow "$FS" "zeroray second factor setup alternative" 20
FD="authentication/flows/zeroray%20second%20factor%20setup%20default/executions"
FA="authentication/flows/zeroray%20second%20factor%20setup%20alternative/executions"
step "$FD" conditional-user-role 0 "without the alternative role" "{\"condUserRole\":\"$alt_role\",\"negate\":\"true\"}"
step "$FA" conditional-user-role 0 "with the alternative role" "{\"condUserRole\":\"$alt_role\",\"negate\":\"false\"}"
auth "$FD" "$default_auth"
auth "$FA" "$alt_auth"
# After the factor, allow access records its amr value: the login that sets
# up a key or TOTP counts as a second factor (issue #169). Keycloak issues
# the code only after the required action has registered the key or
# accepted a code from the new authenticator; a required action alone adds
# nothing to amr.
step "$FD" allow-access-authenticator 20 "amr setup default" "{\"default.reference.value\":\"$default_ref\",\"default.reference.maxAge\":\"36000\"}"
step "$FA" allow-access-authenticator 20 "amr setup alternative" "{\"default.reference.value\":\"$alt_ref\",\"default.reference.maxAge\":\"36000\"}"
# The direct grant (password grant) bypasses the browser flow: with a public
# client such as admin-cli a password alone yields a token, and with
# manage-account that token can delete the user's security key. No component
# uses it in this realm, so the realm's direct grant flow only denies access
# and no client allows direct access grants.
DG="zeroray direct grant denied"
k get "authentication/flows/zeroray%20direct%20grant%20denied/executions" "${R[@]}" >/dev/null 2>&1 \
  || k create authentication/flows "${R[@]}" -s alias="$DG" -s providerId=basic-flow -s topLevel=true -s builtIn=false \
       -s description="Password grants are refused; users log in through the browser with a second factor." >/dev/null
step "authentication/flows/zeroray%20direct%20grant%20denied/executions" deny-access-authenticator 0
k update "realms/$REALM" -s directGrantFlow="$DG"
for cid in $(k get clients "${R[@]}" --fields id,directAccessGrantsEnabled --format csv --noquotes | grep ',true$' | cut -d, -f1); do
  k update "clients/$cid" "${R[@]}" -s directAccessGrantsEnabled=false
done
# Security keys as the second factor: an external authenticator
# (cross-platform), so browsers do not offer to save a platform passkey
# (Apple Passwords) instead, and a touch without the key's PIN, since the
# password is the first factor.
k update "realms/$REALM" -s webAuthnPolicyRpEntityName="ZeroRay" -s webAuthnPolicyRpId="" \
  -s webAuthnPolicyAuthenticatorAttachment=cross-platform -s webAuthnPolicyUserVerificationRequirement=discouraged
# The realm's users need the default roles (account console: view-profile,
# manage-account); users imported from the test realm have none.
first=0
while :; do
  page=$(k get users "${R[@]}" -o "$first" -l 100 --fields id --format csv --noquotes)
  [[ -n "$page" ]] || break
  for uid in $page; do k add-roles "${R[@]}" --uid "$uid" --rolename "default-roles-$REALM"; done
  first=$((first + 100))
done
# Users who have not set up a second factor yet lose a pending
# second-factor required action (the realm's test users carry CONFIGURE_TOTP
# from the import), so the setup subflow picks the factor at their next
# login. Only when the setting is new or changed (realm attribute).
done_for=$(k get "realms/$REALM" --fields 'attributes(zeroraySecondFactor)' --format csv --noquotes 2>/dev/null || true)
if [[ "$done_for" != "$SECOND_FACTOR" ]]; then
  first=0
  while :; do
    page=$(k get users "${R[@]}" -o "$first" -l 100 --fields id --format csv --noquotes)
    [[ -n "$page" ]] || break
    for uid in $page; do
      ! k get "users/$uid/credentials" "${R[@]}" --fields type --format csv --noquotes | grep -qE '^(otp|webauthn)$' || continue
      actions=$(k get "users/$uid" "${R[@]}" --fields requiredActions --format csv --noquotes)
      [[ ",$actions," == *,CONFIGURE_TOTP,* || ",$actions," == *,webauthn-register,* ]] || continue
      # The other actions (for example UPDATE_PASSWORD) stay.
      list=""
      IFS=, read -ra have <<<"$actions"
      for x in "${have[@]}"; do [[ "$x" == CONFIGURE_TOTP || "$x" == webauthn-register ]] || list="$list${list:+,}\"$x\""; done
      k update "users/$uid" "${R[@]}" -s "requiredActions=[$list]"
    done
    first=$((first + 100))
  done
  k update "realms/$REALM" -s "attributes.\"zeroraySecondFactor\"=$SECOND_FACTOR"
fi

say "done (realm $REALM)"
