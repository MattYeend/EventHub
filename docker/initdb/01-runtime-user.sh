# Sourced by the official MySQL image on the FIRST start of an empty data volume only.
#
# Creates the runtime account with NO privileges. Its table rights are granted afterwards by
# "eventhub provision-runtime", which runs as the migration account. This script only lets the
# migration account hand those rights on. Names and passwords are limited to letters, digits
# and underscores, so they can be placed safely inside the SQL below.

for value in "$RUNTIME_USER" "$RUNTIME_PASSWORD"; do
  case "$value" in
    ""|*[!A-Za-z0-9_]*)
      echo "RUNTIME_USER and RUNTIME_PASSWORD must be set and use letters, digits and underscores only" >&2
      exit 1
      ;;
  esac
done

if [ "$RUNTIME_USER" = "$MYSQL_USER" ]; then
  echo "The runtime account must differ from the migration account" >&2
  exit 1
fi

docker_process_sql <<EOSQL
CREATE USER '${RUNTIME_USER}'@'%' IDENTIFIED BY '${RUNTIME_PASSWORD}';
GRANT ALL ON \`${MYSQL_DATABASE}\`.* TO '${MYSQL_USER}'@'%' WITH GRANT OPTION;
EOSQL