import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import Settings
from app.db import Database


class PartialSpeedSubscriptionTests(unittest.TestCase):
    def test_publication_requires_all_probe_conditions_on_latest_single_result(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            settings=Settings(telegram_api_id=0,telegram_api_hash="",telegram_session="",
                sqlite_path=str(Path(temp_dir)/"backend.sqlite3"))
            database=Database(settings)
            database.init_schema()
            now=datetime.now(timezone.utc)
            cases=[
                ("latest-all-pass",[{"health":"SKIPPED","speed":"PASS","kbps":60.0,"bytes":524289}],[("pass",0)],True),
                ("split-pass-fast",[{"health":"PASS","speed":"PASS","kbps":10.0,"bytes":524288},{"health":"PASS","speed":"FAIL","kbps":90.0,"bytes":0}],[("pass",0)],False),
                ("latest-health-fail",[{"health":"PASS","speed":"PASS","kbps":80.0,"bytes":524288},{"health":"FAIL","speed":"SKIPPED","kbps":None,"bytes":0}],[("pass",0)],False),
                ("health-fail-speed-pass",[{"health":"FAIL","speed":"PASS","kbps":80.0,"bytes":524288}],[("pass",0)],True),
                ("latest-speed-fail",[{"health":"PASS","speed":"PASS","kbps":80.0,"bytes":524288},{"health":"PASS","speed":"FAIL","kbps":80.0,"bytes":0}],[("pass",0)],False),
                ("below-512k",[{"health":"PASS","speed":"PASS","kbps":80.0,"bytes":524287}],[("pass",0)],False),
                ("at-threshold",[{"health":"PASS","speed":"PASS","kbps":40.0,"bytes":524288}],[("pass",0)],False),
                ("above-threshold",[{"health":"PASS","speed":"PASS","kbps":40.1,"bytes":524288}],[("pass",0)],True),
                ("direct-speed-only",[{"health":"PASS","speed":"FAIL","kbps":0.0,"bytes":0,"direct":900.0}],[("pass",0)],False),
                ("missing-byte-count",[{"health":"PASS","speed":"PASS","kbps":90.0,"bytes":None}],[("pass",0)],False),
                ("stale-probe",[{"health":"PASS","speed":"PASS","kbps":90.0,"bytes":524288,"age_hours":25}],[("pass",0)],False),
                ("backend-fail-latest",[{"health":"PASS","speed":"PASS","kbps":90.0,"bytes":524288}],[("pass",0),("fail",0)],False),
                ("backend-inconclusive-latest",[{"health":"PASS","speed":"PASS","kbps":90.0,"bytes":524288}],[("pass",0),("inconclusive",0)],False),
                ("stale-backend",[{"health":"PASS","speed":"PASS","kbps":90.0,"bytes":524288}],[("pass",25)],False),
            ]
            for index,(name,probe_rows,backend_rows,expected) in enumerate(cases):
                link=f"vless://{name}@example.com:443"
                link_hash=database.insert_or_update_config(link,"vless","unit-test",index+1,now)
                with database.connect() as conn:
                    for backend_index,(status,age_hours) in enumerate(backend_rows):
                        checked_at=(now-timedelta(hours=age_hours,minutes=len(backend_rows)-backend_index)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                        conn.execute("""INSERT INTO config_checks(link_hash,status,details,checked_at,test_core)
                            VALUES(?,?,'unit-test',?,'hiddify-core')""",(link_hash,status,checked_at))
                    for result_index,result in enumerate(probe_rows):
                        submitted_at=(now-timedelta(hours=result.get("age_hours",0),
                            minutes=len(probe_rows)-result_index)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                        job_id=f"job-{index}-{result_index}"
                        conn.execute("""INSERT INTO probe_jobs(job_id,link_hash,status,created_at,updated_at,probe_id)
                            VALUES(?,?,'completed',?,?,?)""",(job_id,link_hash,submitted_at,submitted_at,"probe-test"))
                        conn.execute("""INSERT INTO probe_results(job_id,link_hash,probe_id,overall_status,
                            health_status,speed_status,speed_kbps,speed_bytes,direct_speed_kbps,submitted_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?)""",
                            (job_id,link_hash,"probe-test",result["speed"],result["health"],
                             result["speed"],result["kbps"],result["bytes"],result.get("direct"),submitted_at))
                    conn.execute("UPDATE raw_configs SET last_status='pass',last_test_core='hiddify-core' WHERE link_hash=?",(link_hash,))
            published=set(database.get_ranked_subscription_configs())
            for name,_probes,_backends,expected in cases:
                self.assertEqual(f"vless://{name}@example.com:443" in published,expected,name)

    def test_hiddify_core_is_eligible_when_independent_speed_passes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            settings=Settings(telegram_api_id=0,telegram_api_hash="",telegram_session="",
                sqlite_path=str(Path(temp_dir)/"backend.sqlite3"))
            database=Database(settings)
            database.init_schema()
            now=datetime.now(timezone.utc)
            stamp=(now-timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            link="vless://hiddify-core@example.com:443"
            link_hash=database.insert_or_update_config(link,"vless","unit-test",1,now)
            with database.connect() as conn:
                conn.execute("""INSERT INTO config_checks(link_hash,status,details,checked_at,test_core)
                    VALUES(?,'pass','unit-test',?,'hiddify-core')""",(link_hash,stamp))
                conn.execute("""INSERT INTO probe_jobs(job_id,link_hash,status,created_at,updated_at,probe_id)
                    VALUES('hiddify-job',?,'completed',?,?,?)""",(link_hash,stamp,stamp,"probe-test"))
                # Health failure remains diagnostic; a completed Speed PASS is
                # independently sufficient for Probe publication policy.
                conn.execute("""INSERT INTO probe_results(job_id,link_hash,probe_id,overall_status,
                    health_status,speed_status,speed_kbps,speed_bytes,submitted_at)
                    VALUES('hiddify-job',?,'probe-test','FAIL','FAIL','PASS',80.0,524288,?)""",
                    (link_hash,stamp))
                conn.execute("UPDATE raw_configs SET last_status='pass' WHERE link_hash=?",(link_hash,))
            self.assertEqual(database.get_ranked_subscription_configs(),[link])

    def test_subscription_has_no_fixed_result_limit(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            settings=Settings(telegram_api_id=0,telegram_api_hash="",telegram_session="",
                sqlite_path=str(Path(temp_dir)/"backend.sqlite3"))
            database=Database(settings)
            database.init_schema()
            now=datetime.now(timezone.utc)
            with database.connect() as conn:
                for index in range(525):
                    link=f"vless://unlimited-{index}@example.com:443"
                    link_hash=database.hash_link(link)
                    stamp=(now-timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    conn.execute("""INSERT INTO raw_configs(link,link_hash,protocol,channel,last_status,
                        last_test_core,is_active) VALUES(?,?,'vless','test','pass','hiddify-core',1)""",(link,link_hash))
                    conn.execute("""INSERT INTO config_checks(link_hash,status,checked_at,test_core)
                        VALUES(?,'pass',?,'hiddify-core')""",(link_hash,stamp))
                    job_id=f"unlimited-job-{index}"
                    conn.execute("""INSERT INTO probe_jobs(job_id,link_hash,status,created_at,updated_at,probe_id)
                        VALUES(?,?,'completed',?,?,?)""",(job_id,link_hash,stamp,stamp,"probe-test"))
                    conn.execute("""INSERT INTO probe_results(job_id,link_hash,probe_id,overall_status,
                        health_status,speed_status,speed_kbps,speed_bytes,submitted_at)
                        VALUES(?,?,?,'PASS','PASS','PASS',60,524288,?)""",(job_id,link_hash,"probe-test",stamp))
            self.assertEqual(len(database.get_ranked_subscription_configs()),525)


if __name__ == "__main__":
    unittest.main()
