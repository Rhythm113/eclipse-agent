/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * MySQL 8 setup for the eclipse-agent change monitor. Create the account
 * first, with a password of your own that you also write to the agent's
 * password_file (mode 0600, owner root):
 *
 *   CREATE USER 'eclipse'@'localhost' IDENTIFIED BY '<password>';
 *
 * then run this file as an administrator:
 *
 *   sudo mysql < /usr/share/eclipse-agent/mysql-setup.sql
 *
 * The agent reads the binary log the way a replica does and never
 * changes data. performance_schema tells it which account owns the
 * connection that made a change.
 */

GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO 'eclipse'@'localhost';
GRANT SELECT ON performance_schema.* TO 'eclipse'@'localhost';

/* Optional. Column names of events logged while binlog_row_metadata was
   not FULL are read from information_schema, which only shows tables the
   account has a privilege on; without one such columns are named col1,
   col2. With binlog_row_metadata = FULL (set below) this is not needed,
   and leaving it out keeps the account from reading table data:

   GRANT SELECT ON shop.* TO 'eclipse'@'localhost';
*/

/* Row events with every column before and after, the column names in the
   log, and the statement text next to the rows. MySQL 8 defaults to ROW
   and FULL for the first two. SET PERSIST survives a restart. */
SET PERSIST binlog_format = 'ROW';
SET PERSIST binlog_row_image = 'FULL';
SET PERSIST binlog_row_metadata = 'FULL';
SET PERSIST binlog_rows_query_log_events = ON;
