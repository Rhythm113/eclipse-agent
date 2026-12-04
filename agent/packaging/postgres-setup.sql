/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * PostgreSQL setup for the eclipse-agent change monitor. Run it as a
 * superuser in every database the agent watches:
 *
 *   sudo -u postgres psql -d <database> -f /usr/share/eclipse-agent/postgres-setup.sql
 *
 * then choose the tables:
 *
 *   SELECT eclipse.watch('public.accounts');      one table
 *   SELECT eclipse.watch_schema('public');        every table in a schema
 *
 * The server needs wal_level = logical (postgresql.conf, restart). Set
 * max_slot_wal_keep_size too, so a stopped agent cannot fill the disk
 * with retained WAL; the agent reports the lost slot as a gap.
 *
 * What it creates:
 *   role eclipse          LOGIN REPLICATION, no password. Give it one with
 *                         \password eclipse and write that password to the
 *                         agent's password_file.
 *   publication eclipse   the tables the agent receives changes for.
 *   eclipse.identity()    statement trigger. Before each INSERT, UPDATE,
 *                         DELETE or TRUNCATE it writes the session user,
 *                         role, client address, program, backend pid and
 *                         statement into the WAL as a logical message.
 *                         The agent pairs it with the row changes that
 *                         follow in the same transaction.
 *   eclipse.watch()       REPLICA IDENTITY FULL (old values of every
 *                         column), the trigger, and the publication.
 *   eclipse.sync_watch()  the only function the eclipse role may run: it
 *                         applies the tables chosen on the dashboard's
 *                         Database page (watch the chosen ones, unwatch
 *                         the rest). The agent calls it only after a
 *                         choice is made there or with sync_publication
 *                         set in agent.conf.
 *
 * The script can be run again; it changes nothing that is already set.
 */

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'eclipse') THEN
    CREATE ROLE eclipse LOGIN REPLICATION;
  END IF;
END
$$;

DO $$
BEGIN
  EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO eclipse', pg_catalog.current_database());
END
$$;

CREATE SCHEMA IF NOT EXISTS eclipse;
REVOKE ALL ON SCHEMA eclipse FROM PUBLIC;
GRANT USAGE ON SCHEMA eclipse TO PUBLIC;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication WHERE pubname = 'eclipse') THEN
    CREATE PUBLICATION eclipse;
  END IF;
END
$$;

/*
 * SECURITY DEFINER so that every role can write the message: calling
 * pg_logical_emit_message directly needs more than an ordinary role has.
 * A trigger function cannot be called on its own, so no role can use it
 * to write a message with made-up content. session_user, the role setting,
 * the client address, the program name, the pid and the statement all
 * describe the caller's session, not the function owner.
 */
CREATE OR REPLACE FUNCTION eclipse.identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  r text := pg_catalog.current_setting('role');
BEGIN
  PERFORM pg_catalog.pg_logical_emit_message(true, 'eclipse', pg_catalog.json_build_object(
    'user', session_user::text,
    'role', CASE WHEN r IS NULL OR r = 'none' THEN session_user::text ELSE r END,
    'client', pg_catalog.host(pg_catalog.inet_client_addr()),
    'app', pg_catalog.current_setting('application_name'),
    'pid', pg_catalog.pg_backend_pid(),
    'statement', pg_catalog.left(pg_catalog.current_query(), 4096))::text);
  RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION eclipse.identity() FROM PUBLIC;

/* Watch one table: old values of every column, the identity trigger, and
   membership of the publication. */
CREATE OR REPLACE FUNCTION eclipse.watch(t regclass) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  EXECUTE pg_catalog.format('ALTER TABLE %s REPLICA IDENTITY FULL', t);
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid = t AND tgname = 'eclipse_identity') THEN
    EXECUTE pg_catalog.format('CREATE TRIGGER eclipse_identity BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON %s '
                              'FOR EACH STATEMENT EXECUTE FUNCTION eclipse.identity()', t);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication_rel pr JOIN pg_catalog.pg_publication p ON p.oid = pr.prpubid
                 WHERE p.pubname = 'eclipse' AND pr.prrelid = t)
     AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication WHERE pubname = 'eclipse' AND puballtables) THEN
    EXECUTE pg_catalog.format('ALTER PUBLICATION eclipse ADD TABLE %s', t);
  END IF;
END
$$;
REVOKE ALL ON FUNCTION eclipse.watch(regclass) FROM PUBLIC;

/* Stop watching a table. REPLICA IDENTITY is left as it is. */
CREATE OR REPLACE FUNCTION eclipse.unwatch(t regclass) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  EXECUTE pg_catalog.format('DROP TRIGGER IF EXISTS eclipse_identity ON %s', t);
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_publication_rel pr JOIN pg_catalog.pg_publication p ON p.oid = pr.prpubid
             WHERE p.pubname = 'eclipse' AND pr.prrelid = t) THEN
    EXECUTE pg_catalog.format('ALTER PUBLICATION eclipse DROP TABLE %s', t);
  END IF;
END
$$;
REVOKE ALL ON FUNCTION eclipse.unwatch(regclass) FROM PUBLIC;

/* Watch every ordinary and partitioned table of a schema. Tables made
   later need their own eclipse.watch(). */
CREATE OR REPLACE FUNCTION eclipse.watch_schema(s text) RETURNS integer
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t regclass;
  n integer := 0;
BEGIN
  FOR t IN SELECT c.oid::regclass FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace ns ON ns.oid = c.relnamespace
           WHERE ns.nspname = s AND c.relkind IN ('r', 'p') AND NOT c.relispartition ORDER BY c.relname
  LOOP
    PERFORM eclipse.watch(t);
    n := n + 1;
  END LOOP;
  RETURN n;
END
$$;
REVOKE ALL ON FUNCTION eclipse.watch_schema(text) FROM PUBLIC;

/*
 * Keep the publication in step with the tables chosen on the dashboard
 * (Phase 20). schemas[i] and tables[i] name one table to watch; with
 * prune, publication tables not named are no longer watched. It runs as
 * its owner (SECURITY DEFINER) so the agent's account can apply a choice
 * without being a superuser, and it only touches ordinary and partitioned
 * tables outside the system schemas. Returns how many tables changed.
 */
CREATE OR REPLACE FUNCTION eclipse.sync_watch(schemas text[], tables text[], prune boolean) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  want oid[] := '{}';
  t regclass;
  i integer;
  n integer := 0;
BEGIN
  IF pg_catalog.cardinality(schemas) IS DISTINCT FROM pg_catalog.cardinality(tables) THEN
    RAISE EXCEPTION 'schemas and tables differ in length';
  END IF;
  FOR i IN 1 .. COALESCE(pg_catalog.cardinality(tables), 0) LOOP
    IF schemas[i] IS NULL OR tables[i] IS NULL OR schemas[i] IN ('pg_catalog', 'information_schema', 'eclipse')
       OR schemas[i] LIKE 'pg\_%' THEN
      CONTINUE;
    END IF;
    t := pg_catalog.to_regclass(pg_catalog.format('%I.%I', schemas[i], tables[i]));
    IF t IS NULL OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid = t AND c.relkind IN ('r', 'p')
                                AND NOT c.relispartition) THEN
      CONTINUE;
    END IF;
    want := want || t::oid;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication_rel pr JOIN pg_catalog.pg_publication p ON p.oid = pr.prpubid
                   WHERE p.pubname = 'eclipse' AND pr.prrelid = t)
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid = t AND tgname = 'eclipse_identity')
       OR (SELECT c.relreplident FROM pg_catalog.pg_class c WHERE c.oid = t) <> 'f' THEN
      PERFORM eclipse.watch(t);
      n := n + 1;
    END IF;
  END LOOP;
  IF prune THEN
    FOR t IN SELECT pr.prrelid::regclass FROM pg_catalog.pg_publication_rel pr
             JOIN pg_catalog.pg_publication p ON p.oid = pr.prpubid
             WHERE p.pubname = 'eclipse' AND NOT (pr.prrelid = ANY (want))
    LOOP
      PERFORM eclipse.unwatch(t);
      n := n + 1;
    END LOOP;
  END IF;
  RETURN n;
END
$$;
REVOKE ALL ON FUNCTION eclipse.sync_watch(text[], text[], boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION eclipse.sync_watch(text[], text[], boolean) TO eclipse;
