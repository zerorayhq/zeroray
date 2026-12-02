#!/bin/bash
# Second factor and account settings for the bundled Keycloak realm, step 9
# of deploy/kubernetes/README.md. It runs INSIDE the Keycloak container, which
# has kcadm.sh and the bootstrap admin credentials in its environment:
#
#   kubectl -n zeroray-idp exec -i deploy/zeroray-keycloak -- bash -s < keycloak-realm-setup.sh
#
# Safe to run again; every step checks what is already there. Environment:
#   REALM          realm name (default zeroray-dev, the test realm)
#   SECOND_FACTOR  webauthn (default: security key such as a YubiKey first,
#                  authenticator app as the alternative) or totp (the other
#                  way round)
#
# It does what deploy/single-node/install.sh does for the same realm
# (keycloak_realm_mfa, FR-IDN-04), plus the settings learned on the first
# installations:
#   - security key (WebAuthn) as second factor next to TOTP, with amr "hwk";
#   - a second factor on every login: a user without one (new, or after
#     deleting the last one) registers the chosen factor before the login
#     completes ("Condition - credential", Keycloak 26.4 or later);
#   - no password grant (direct access) for any client;
#   - security keys used as a second factor only: cross-platform keys (a
#     YubiKey), no PIN (user verification discouraged);
#   - users may delete their own second factors in the account console (the
#     next login then registers a new one);
#   - every user holds the realm's default roles, without which the account
#     console answers 403;
#   - the group zeroray-policy-admins with alice in it, for the Policy
#     Administrator role mapping (separation of duties: the System
#     Administrator role cannot write policies);
#   - the admin console logs in on the port-forward (master realm frontend
#     URL http://localhost:8080).
set -euo pipefail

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

say "admin console on the port-forward (master realm frontend URL)"
k update realms/master -s attributes.frontendUrl=http://localhost:8080

say "required actions: second factor ($SECOND_FACTOR first), password change, credential deletion"
webauthn_default=true totp_default=false
[[ "$SECOND_FACTOR" == webauthn ]] || { webauthn_default=false totp_default=true; }
for a in "webauthn-register:Webauthn Register:$webauthn_default" \
         "CONFIGURE_TOTP:Configure OTP:$totp_default" \
         "UPDATE_PASSWORD:Update Password:false" \
         "delete_credential:Delete Credential:false"; do
  id=${a%%:*} rest=${a#*:}
  name=${rest%%:*} default=${rest##*:}
  k get "authentication/required-actions/$id" "${R[@]}" >/dev/null 2>&1 \
    || k create authentication/register-required-action "${R[@]}" -s providerId="$id" -s name="$name"
  k update "authentication/required-actions/$id" "${R[@]}" -s alias="$id" -s providerId="$id" -s name="$name" \
    -s enabled=true -s defaultAction="$default"
done

say "login flow: TOTP code or security key as second step (amr otp / hwk)"
F="authentication/flows/zeroray%20browser%20otp/executions"
ex() { k get "$F" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ",$1\$" | cut -d, -f1; }
[[ -n "$(ex webauthn-authenticator)" ]] || k create "$F/execution" "${R[@]}" -s provider=webauthn-authenticator
wid=$(ex webauthn-authenticator)
k get "$F" "${R[@]}" --fields providerId,authenticationConfig --format csv --noquotes \
  | grep -q '^webauthn-authenticator,.\+' \
  || k create "authentication/executions/$wid/config" "${R[@]}" -s alias="amr hwk" \
       -s 'config."default.reference.value"=hwk' -s 'config."default.reference.maxAge"=36000' >/dev/null
# The alternative with the lower priority is offered first; "Try another
# way" on the login page offers the other.
otp_prio=10 webauthn_prio=20
[[ "$SECOND_FACTOR" != webauthn ]] || { otp_prio=20 webauthn_prio=10; }
k update "$F" "${R[@]}" -b "{\"id\":\"$(ex conditional-user-configured)\",\"requirement\":\"REQUIRED\",\"priority\":0}"

# The subflow above runs only for users who have a second factor
# ("user configured"). Without a safety net, a user with neither a key nor
# an authenticator app (a new user whose required action was removed, or
# one who deleted their only factor) would log in with the password alone.
# The subflow "zeroray second factor setup" runs when no second factor
# was used in this login and holds the chosen factor as REQUIRED: Keycloak
# then sends the user to register it before the login completes.
FORMS="authentication/flows/zeroray%20browser%20forms/executions"
SETUP_ALIAS="zeroray second factor setup"
S="authentication/flows/zeroray%20second%20factor%20setup/executions"
fx() { k get "$FORMS" "${R[@]}" --fields id,displayName --format csv --noquotes | grep ",$1\$" | cut -d, -f1; }
[[ -n "$(fx "$SETUP_ALIAS")" ]] || k create "$FORMS/flow" "${R[@]}" -s alias="$SETUP_ALIAS" -s type=basic-flow \
  -s provider=registration-page-form -s description="Registers the chosen second factor when the login used none (FR-IDN-04)." >/dev/null
k update "$FORMS" "${R[@]}" -b "{\"id\":\"$(fx "$SETUP_ALIAS")\",\"requirement\":\"CONDITIONAL\",\"priority\":30}"
sx() { k get "$S" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ",$1\$" | cut -d, -f1; }
if [[ -z "$(sx conditional-credential)" ]]; then
  k create "$S/execution" "${R[@]}" -s provider=conditional-credential >/dev/null
  k create "authentication/executions/$(sx conditional-credential)/config" "${R[@]}" -s alias="no second factor used" \
    -s 'config.credentials=webauthn##otp' -s config.included=false >/dev/null
fi
k update "$S" "${R[@]}" -b "{\"id\":\"$(sx conditional-credential)\",\"requirement\":\"REQUIRED\",\"priority\":10}"
want_auth=webauthn-authenticator other_auth=auth-otp-form
[[ "$SECOND_FACTOR" == webauthn ]] || { want_auth=auth-otp-form other_auth=webauthn-authenticator; }
old=$(sx "$other_auth" || true)
[[ -z "$old" ]] || k delete "authentication/executions/$old" "${R[@]}"
[[ -n "$(sx "$want_auth")" ]] || k create "$S/execution" "${R[@]}" -s provider="$want_auth" >/dev/null
k update "$S" "${R[@]}" -b "{\"id\":\"$(sx "$want_auth")\",\"requirement\":\"REQUIRED\",\"priority\":20}"
k update "$F" "${R[@]}" -b "{\"id\":\"$(ex auth-otp-form)\",\"requirement\":\"ALTERNATIVE\",\"priority\":$otp_prio}"
k update "$F" "${R[@]}" -b "{\"id\":\"$wid\",\"requirement\":\"ALTERNATIVE\",\"priority\":$webauthn_prio}"

say "password grant (direct access) denied for every client"
# A password-only token (for example from the public client admin-cli) would
# reach the account REST API (manage-account) and could delete a user's key;
# the realm's direct grant flow therefore only denies.
DG="zeroray direct grant denied"
k get authentication/flows "${R[@]}" --fields alias --format csv --noquotes | grep -qx "$DG" \
  || k create authentication/flows "${R[@]}" -s alias="$DG" -s providerId=basic-flow -s topLevel=true -s builtIn=false \
       -s description="Refuses the resource owner password grant (FR-IDN-04)." >/dev/null
D="authentication/flows/zeroray%20direct%20grant%20denied/executions"
dx() { k get "$D" "${R[@]}" --fields id,providerId --format csv --noquotes | grep ",deny-access-authenticator\$" | cut -d, -f1; }
[[ -n "$(dx)" ]] || k create "$D/execution" "${R[@]}" -s provider=deny-access-authenticator >/dev/null
k update "$D" "${R[@]}" -b "{\"id\":\"$(dx)\",\"requirement\":\"REQUIRED\"}"
k update "realms/$REALM" -s directGrantFlow="$DG"

say "security key policy: cross-platform keys, no PIN"
k update "realms/$REALM" -s webAuthnPolicyRpEntityName=ZeroRay -s webAuthnPolicyRpId= \
  -s webAuthnPolicyAuthenticatorAttachment=cross-platform \
  -s webAuthnPolicyUserVerificationRequirement=discouraged

say "group zeroray-policy-admins"
gid=$(k get groups "${R[@]}" -q search=zeroray-policy-admins --fields id,name --format csv --noquotes \
  | grep ',zeroray-policy-admins$' | cut -d, -f1 || true)
[[ -n "$gid" ]] || gid=$(k create groups "${R[@]}" -s name=zeroray-policy-admins -i)
alice=$(k get users "${R[@]}" -q username=alice -q exact=true --fields id --format csv --noquotes || true)
if [[ -n "$alice" ]]; then
  k update "users/$alice/groups/$gid" "${R[@]}" -s realm="$REALM" -s userId="$alice" -s groupId="$gid" -n
fi

say "users: default roles; second factor not yet set up -> $SECOND_FACTOR"
want=webauthn-register other=CONFIGURE_TOTP
[[ "$SECOND_FACTOR" == webauthn ]] || { want=CONFIGURE_TOTP other=webauthn-register; }
first=0
while :; do
  page=$(k get users "${R[@]}" -o "$first" -l 100 --fields id --format csv --noquotes)
  [[ -n "$page" ]] || break
  for uid in $page; do
    k add-roles "${R[@]}" --uid "$uid" --rolename "default-roles-$REALM"
    # Users who already have a second factor keep it.
    ! k get "users/$uid/credentials" "${R[@]}" --fields type --format csv --noquotes | grep -qE '^(otp|webauthn)$' || continue
    actions=$(k get "users/$uid" "${R[@]}" --fields requiredActions --format csv --noquotes)
    [[ ",$actions," == *",$other,"* ]] || continue
    list="\"$want\""
    IFS=, read -ra have <<<"$actions"
    for x in "${have[@]}"; do [[ -z "$x" || "$x" == "$other" || "$x" == "$want" ]] || list="$list,\"$x\""; done
    k update "users/$uid" "${R[@]}" -s "requiredActions=[$list]"
  done
  first=$((first + 100))
done

say "done (realm $REALM)"
