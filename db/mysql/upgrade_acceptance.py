"""升级既有测试库。执行前备份并暂停应用。新库直接加载基线 SQL。"""
from pathlib import Path
import argparse
import hashlib
import subprocess

root = Path(__file__).parent
parser = argparse.ArgumentParser()
parser.add_argument("--mysql", required=True)
parser.add_argument("--defaults", required=True)
parser.add_argument("--database", choices=["safe_live", "safe_delivery_test"], required=True)
options = parser.parse_args()


def sql(statement):
    result = subprocess.run([options.mysql, "--defaults-file="+options.defaults, "--default-character-set=utf8mb4",
                             "-N", "-B", options.database], input=statement, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr[-600:])
    return result.stdout.strip()


if options.database == "safe_live":
    fingerprint = Path("/var/lib/safe-live/account.sha256").read_text().strip()
    if sql("select account_hash from cloud_context where id=1") != fingerprint:
        raise RuntimeError("测试控制身份与库不符")
live = (root/"live.sql").read_text()
relations = (root/"relations.sql").read_text()
roles = (root/"roles.sql").read_text()
tables = live[live.index("CREATE TABLE IF NOT EXISTS execution_log"):]
view = live[live.index("CREATE OR REPLACE VIEW member_accounts"):live.index("DELIMITER //")]
routines = []
for file, kind, name in [(live,"PROCEDURE","record_request"), (relations,"PROCEDURE","sync_console"),
                         (relations,"PROCEDURE","normalize_group"), (roles,"PROCEDURE","sync_role"),
                         (relations,"TRIGGER","normalize_request"), (relations,"TRIGGER","group_update")]:
    start = file.index("CREATE "+kind+" "+name+("(" if kind=="PROCEDURE" else " "))
    routines.append("DROP "+kind+" IF EXISTS "+name+"//\n"+file[start:file.index("END//",start)+5])
upgrade = tables+view+"DELIMITER //\n"+"\n".join(routines)+"\nDELIMITER ;\n"+(root/"optional-destinations.sql").read_text()
digest = hashlib.sha256(upgrade.encode()).hexdigest()
sql(tables)
old = sql("select digest from schema_history where version=2")
if old:
    if old != digest:
        raise RuntimeError("迁移内容变化，请建立新版本")
    print("已应用版本 2")
else:
    if sql("select count(*) from (select pending_delivery from approvals where pending_delivery is not null group by pending_delivery having count(*)>1) x")!="0":
        raise RuntimeError("历史交付存在多个待审批版本，先人工核对")
    if sql("select count(*) from information_schema.statistics where table_schema=database() and table_name='approvals' and index_name='one_pending_delivery'")=="0":
        sql("alter table approvals add unique key one_pending_delivery(pending_delivery)")
    sql(upgrade)
    sql("insert into schema_history(version,digest) values(2,'"+digest+"')")
    print("数据库升级至版本 2")
