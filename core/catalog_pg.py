"""100w 店铺 / 6000w 商品持久化存储与批量 UNNEST Upsert 引擎。"""
from __future__ import annotations

import zlib
from pathlib import Path
from typing import Any, Sequence

import psycopg
from psycopg.rows import dict_row


def _row_hash(item: dict[str, Any]) -> int:
    sig = (
        f"{item.get('title','')}|{item.get('price',0)}|{item.get('price_min',0)}|"
        f"{item.get('price_max',0)}|{item.get('stock',0)}|{item.get('sold',0)}|"
        f"{item.get('historical_sold',0)}|{item.get('status',1)}"
    )
    return zlib.crc32(sig.encode("utf-8"))


class CatalogPGStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(self.dsn, row_factory=dict_row, autocommit=True)

    def ensure_schema(self) -> None:
        sql_path = Path(__file__).resolve().parents[1] / "sql" / "catalog_schema.sql"
        ddl = sql_path.read_text(encoding="utf-8")
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute(ddl)

    def upsert_shops_batch(self, shops: Sequence[dict[str, Any]], sync_interval_days: int = 7) -> int:
        if not shops:
            return 0
        shop_ids = [int(s["shop_id"]) for s in shops]
        regions = [str(s.get("region") or "th") for s in shops]
        usernames = [str(s.get("username") or "") for s in shops]
        names = [str(s.get("shop_name") or "") for s in shops]
        item_cnts = [int(s.get("item_count") or 0) for s in shops]
        followers = [int(s.get("follower_count") or 0) for s in shops]
        ratings = [float(s.get("rating_star") or 0.0) for s in shops]
        statuses = [int(s.get("status") or 0) for s in shops]

        with self.connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO shopee_shops (
                    shop_id, region, username, shop_name, item_count, follower_count, rating_star, status,
                    next_sync_at, last_synced_at, updated_at
                )
                SELECT
                    u.shop_id, u.region, u.username, u.shop_name, u.item_count, u.follower_count, u.rating_star, u.status,
                    NOW() + make_interval(days => %s), NOW(), NOW()
                FROM unnest(
                    %s::bigint[], %s::text[], %s::text[], %s::text[],
                    %s::int[], %s::int[], %s::real[], %s::smallint[]
                ) AS u(shop_id, region, username, shop_name, item_count, follower_count, rating_star, status)
                ON CONFLICT (shop_id) DO UPDATE SET
                    username = EXCLUDED.username,
                    shop_name = EXCLUDED.shop_name,
                    item_count = EXCLUDED.item_count,
                    follower_count = EXCLUDED.follower_count,
                    rating_star = EXCLUDED.rating_star,
                    status = EXCLUDED.status,
                    next_sync_at = EXCLUDED.next_sync_at,
                    last_synced_at = NOW(),
                    updated_at = NOW()
                """,
                (sync_interval_days, shop_ids, regions, usernames, names, item_cnts, followers, ratings, statuses),
            )
            return cur.rowcount or len(shops)

    def upsert_items_batch(self, items: Sequence[dict[str, Any]], sync_interval_days: int = 7) -> int:
        if not items:
            return 0
        shop_ids = [int(x["shop_id"]) for x in items]
        item_ids = [int(x["item_id"]) for x in items]
        regions = [str(x.get("region") or "th") for x in items]
        cat_ids = [int(x.get("cat_id") or 0) for x in items]
        titles = [str(x.get("title") or "") for x in items]
        currencies = [str(x.get("currency") or "") for x in items]
        prices = [int(x.get("price") or 0) for x in items]
        price_mins = [int(x.get("price_min") or 0) for x in items]
        price_maxs = [int(x.get("price_max") or 0) for x in items]
        price_befores = [int(x.get("price_before_discount") or 0) for x in items]
        stocks = [int(x.get("stock") or 0) for x in items]
        solds = [int(x.get("sold") or 0) for x in items]
        hist_solds = [int(x.get("historical_sold") or 0) for x in items]
        ratings = [float(x.get("rating_star") or 0.0) for x in items]
        cmts = [int(x.get("cmt_count") or 0) for x in items]
        statuses = [int(x.get("status") if x.get("status") is not None else 1) for x in items]
        hashes = [_row_hash(x) for x in items]

        with self.connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO shopee_items (
                    shop_id, item_id, region, cat_id, title, currency,
                    price, price_min, price_max, price_before_discount,
                    stock, sold, historical_sold, rating_star, cmt_count, status, extra_hash,
                    next_sync_at, last_synced_at, updated_at
                )
                SELECT
                    u.shop_id, u.item_id, u.region, u.cat_id, u.title, u.currency,
                    u.price, u.price_min, u.price_max, u.price_before_discount,
                    u.stock, u.sold, u.historical_sold, u.rating_star, u.cmt_count, u.status, u.extra_hash,
                    NOW() + make_interval(days => %s), NOW(), NOW()
                FROM unnest(
                    %s::bigint[], %s::bigint[], %s::text[], %s::int[], %s::text[], %s::text[],
                    %s::bigint[], %s::bigint[], %s::bigint[], %s::bigint[],
                    %s::int[], %s::int[], %s::int[], %s::real[], %s::int[], %s::smallint[], %s::bigint[]
                ) AS u(
                    shop_id, item_id, region, cat_id, title, currency,
                    price, price_min, price_max, price_before_discount,
                    stock, sold, historical_sold, rating_star, cmt_count, status, extra_hash
                )
                ON CONFLICT (shop_id, item_id) DO UPDATE SET
                    cat_id = CASE WHEN shopee_items.extra_hash IS DISTINCT FROM EXCLUDED.extra_hash THEN EXCLUDED.cat_id ELSE shopee_items.cat_id END,
                    title = CASE WHEN shopee_items.extra_hash IS DISTINCT FROM EXCLUDED.extra_hash THEN EXCLUDED.title ELSE shopee_items.title END,
                    price = EXCLUDED.price,
                    price_min = EXCLUDED.price_min,
                    price_max = EXCLUDED.price_max,
                    price_before_discount = EXCLUDED.price_before_discount,
                    stock = EXCLUDED.stock,
                    sold = EXCLUDED.sold,
                    historical_sold = EXCLUDED.historical_sold,
                    rating_star = EXCLUDED.rating_star,
                    cmt_count = EXCLUDED.cmt_count,
                    status = EXCLUDED.status,
                    extra_hash = EXCLUDED.extra_hash,
                    next_sync_at = EXCLUDED.next_sync_at,
                    last_synced_at = NOW(),
                    updated_at = CASE WHEN shopee_items.extra_hash IS DISTINCT FROM EXCLUDED.extra_hash THEN NOW() ELSE shopee_items.updated_at END
                """,
                (
                    sync_interval_days,
                    shop_ids, item_ids, regions, cat_ids, titles, currencies,
                    prices, price_mins, price_maxs, price_befores,
                    stocks, solds, hist_solds, ratings, cmts, statuses, hashes,
                ),
            )
            return cur.rowcount or len(items)

    def claim_due_items(self, limit: int = 1000, lease_minutes: int = 30) -> list[dict[str, Any]]:
        """领取本周到期需要刷新的商品（顺延 next_sync_at 防止重复派发）。"""
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                WITH picked AS (
                    SELECT shop_id, item_id
                    FROM shopee_items
                    WHERE status = 1 AND next_sync_at <= NOW()
                    ORDER BY next_sync_at ASC
                    LIMIT %s
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE shopee_items t
                SET next_sync_at = NOW() + make_interval(mins => %s)
                FROM picked
                WHERE t.shop_id = picked.shop_id AND t.item_id = picked.item_id
                RETURNING t.shop_id, t.item_id, t.region
                """,
                (limit, lease_minutes),
            )
            return [dict(r) for r in cur.fetchall()]
