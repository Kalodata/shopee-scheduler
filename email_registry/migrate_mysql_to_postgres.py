"""一次性迁移工具。密码通过环境变量传入，不生成数据转储文件。"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import pymysql
import psycopg
from psycopg.rows import dict_row

COLUMNS = ['id', 'email', 'password_encrypted', 'client_id', 'refresh_token_encrypted',
           'created_at', 'status', 'shopee', 'ins', 'tiktok', 'facebook']


def normalize(rows):
    result = []
    for row in rows:
        values = {name: row[name] for name in COLUMNS}
        created = values['created_at']
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        values['created_at'] = created.astimezone(timezone.utc).isoformat(timespec='microseconds')
        result.append(values)
    return result


def fingerprint(rows):
    return hashlib.sha256(json.dumps(normalize(rows), sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def migrate(verify_only=False):
    source = pymysql.connect(host=os.getenv('MYSQL_HOST', '127.0.0.1'),
                             port=int(os.getenv('MYSQL_PORT', '13306')),
                             user=os.getenv('MYSQL_USER', 'taskapp'), password=os.environ['MYSQL_PASSWORD'],
                             database=os.getenv('MYSQL_DATABASE', 'tasks'), charset='utf8mb4',
                             cursorclass=pymysql.cursors.DictCursor, init_command="SET time_zone='+00:00'")
    try:
        with source.cursor() as cur:
            cur.execute('SELECT ' + ','.join(COLUMNS) + ' FROM emails ORDER BY id')
            rows = cur.fetchall()
            cur.execute('SET SESSION information_schema_stats_expiry=0')
            cur.execute("SELECT AUTO_INCREMENT AS next_id FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s AND TABLE_NAME='emails'", (os.getenv('MYSQL_DATABASE', 'tasks'),))
            source_next = cur.fetchone()['next_id'] or 1
    finally:
        source.close()
    with psycopg.connect(row_factory=dict_row, options='-c timezone=UTC') as target:
        if not verify_only:
            target.execute(Path(__file__).with_name('schema.sql').read_text(encoding='utf-8'))
            if target.execute('SELECT COUNT(*) AS n FROM emails').fetchone()['n']:
                raise RuntimeError('目标表已有数据，停止迁移，避免覆盖')
            sql = 'INSERT INTO emails (' + ','.join(COLUMNS) + ') VALUES (' + ','.join(['%s'] * len(COLUMNS)) + ')'
            values = []
            for row in rows:
                record = dict(row)
                record['created_at'] = record['created_at'].replace(tzinfo=timezone.utc)
                values.append(tuple(record[name] for name in COLUMNS))
            with target.cursor() as cur:
                cur.executemany(sql, values)
            next_id = max(source_next, max((r['id'] for r in rows), default=0) + 1)
            target.execute("SELECT setval(pg_get_serial_sequence('emails','id'),%s,%s)", (max(1, next_id - 1), next_id > 1))
        copied = target.execute('SELECT ' + ','.join(COLUMNS) + ' FROM emails ORDER BY id').fetchall()
        if fingerprint(rows) != fingerprint(copied):
            raise RuntimeError('迁移前后数据指纹不一致')
        sequence = target.execute('SELECT last_value,is_called FROM emails_id_seq').fetchone()
        target_next = sequence['last_value'] + int(sequence['is_called'])
        expected_next = max(source_next, max((r['id'] for r in rows), default=0) + 1)
        if target_next != expected_next:
            raise RuntimeError('迁移前后下一自增值不一致')
        report = {'rows': len(copied), 'all_fields_verified': True,
                  'source_next_id': source_next, 'target_next_id': target_next,
                  'status': dict(Counter(r['status'] for r in copied)),
                  'platforms': {p: sum(r[p] for r in copied) for p in ('shopee','ins','tiktok','facebook')}}
        print(json.dumps(report, ensure_ascii=False))
        return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='MySQL 邮箱数据迁移到 PostgreSQL')
    parser.add_argument('--verify-only', action='store_true')
    migrate(parser.parse_args().verify_only)
