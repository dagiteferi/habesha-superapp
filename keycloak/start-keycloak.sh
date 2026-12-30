#!/bin/sh
set -eu

: "${KEYCLOAK_CUSTOMER_CLIENT_SECRET:?KEYCLOAK_CUSTOMER_CLIENT_SECRET must be set}"
: "${KEYCLOAK_INTERNAL_CLIENT_SECRET:?KEYCLOAK_INTERNAL_CLIENT_SECRET must be set}"
: "${KEYCLOAK_STAFF_CLIENT_SECRET:?KEYCLOAK_STAFF_CLIENT_SECRET must be set}"

mkdir -p /opt/keycloak/data/import

for f in /opt/keycloak/realm-templates/*.json; do
  name="$(basename "$f")"
  sed \
    -e "s|\${env\.KEYCLOAK_CUSTOMER_CLIENT_SECRET}|${KEYCLOAK_CUSTOMER_CLIENT_SECRET}|g" \
    -e "s|\${env\.KEYCLOAK_INTERNAL_CLIENT_SECRET}|${KEYCLOAK_INTERNAL_CLIENT_SECRET}|g" \
    -e "s|\${env\.KEYCLOAK_STAFF_CLIENT_SECRET}|${KEYCLOAK_STAFF_CLIENT_SECRET}|g" \
    "$f" > "/opt/keycloak/data/import/$name"
done

exec /opt/keycloak/bin/kc.sh start-dev --import-realm
