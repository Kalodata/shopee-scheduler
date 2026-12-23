-- 店铺 100w / 商品 6000w 周级持久更新库结构（PostgreSQL 16+ / 19）
-- 建议独立建库：CREATE DATABASE shopee_catalog WITH ENCODING 'UTF8';

CREATE TABLE IF NOT EXISTS shopee_shops (
    shop_id         BIGINT PRIMARY KEY,
    region          VARCHAR(8) NOT NULL DEFAULT 'th',
    username        VARCHAR(128) NOT NULL DEFAULT '',
    shop_name       VARCHAR(255) NOT NULL DEFAULT '',
    item_count      INTEGER NOT NULL DEFAULT 0,
    follower_count  INTEGER NOT NULL DEFAULT 0,
    rating_star     REAL NOT NULL DEFAULT 0,
    status          SMALLINT NOT NULL DEFAULT 0,      -- 0正常 1闭店/异常
    sync_cursor     VARCHAR(128) NOT NULL DEFAULT '', -- 店铺商品列表分页游标
    next_sync_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced_at  TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_shopee_shops_due
    ON shopee_shops (next_sync_at, shop_id)
    WHERE status = 0;

-- 商品主表按 shop_id 做 32 个 HASH 分区（每区约 187w 行，索引与 VACUUM 保持轻量）
CREATE TABLE IF NOT EXISTS shopee_items (
    shop_id                 BIGINT NOT NULL,
    item_id                 BIGINT NOT NULL,
    region                  VARCHAR(8) NOT NULL DEFAULT 'th',
    cat_id                  INTEGER NOT NULL DEFAULT 0,
    title                   TEXT NOT NULL DEFAULT '',
    currency                VARCHAR(8) NOT NULL DEFAULT '',
    price                   BIGINT NOT NULL DEFAULT 0,
    price_min               BIGINT NOT NULL DEFAULT 0,
    price_max               BIGINT NOT NULL DEFAULT 0,
    price_before_discount   BIGINT NOT NULL DEFAULT 0,
    stock                   INTEGER NOT NULL DEFAULT 0,
    sold                    INTEGER NOT NULL DEFAULT 0,
    historical_sold         INTEGER NOT NULL DEFAULT 0,
    rating_star             REAL NOT NULL DEFAULT 0,
    cmt_count               INTEGER NOT NULL DEFAULT 0,
    status                  SMALLINT NOT NULL DEFAULT 1, -- 1在售 0下架/删除
    extra_hash              BIGINT NOT NULL DEFAULT 0,   -- 业务字段摘要哈希，用于快速跳过无变化更新
    next_sync_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (shop_id, item_id)
) PARTITION BY HASH (shop_id);

DO $$
DECLARE
    i INT;
BEGIN
    FOR i IN 0..31 LOOP
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS shopee_items_p%s PARTITION OF shopee_items FOR VALUES WITH (MODULUS 32, REMAINDER %s);',
            lpad(i::text, 2, '0'),
            i
        );
    END LOOP;
END $$;

CREATE INDEX IF NOT EXISTS idx_shopee_items_due
    ON shopee_items (next_sync_at)
    WHERE status = 1;
