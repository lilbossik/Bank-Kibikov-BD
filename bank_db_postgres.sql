-- Проект учебного банка — база данных (PostgreSQL)
-- Версия: 1.0 (демо-скрипт для локальной VM/localhost)
-- Автор: ваша бригада №3 (База данных)
-- --------------------------------------------------------------
-- СОДЕРЖИМОЕ:
--  • Расширения (pgcrypto, citext)
--  • Схемы: bank, audit, integration
--  • Типы ENUM
--  • Таблицы: users, admins, accounts, transactions, entries, receipts,
--             recovery_codes, audit_log, outbox
--  • Функции безопасности: hash/verify пароля (динамическая + статическая соль/pepper)
--  • 2FA: хранение TOTP-секрета (шифрование), recovery-коды (bcrypt+salt)
--  • Бухгалтерия: двойная запись (transactions + entries), баланс по триггеру
--  • «Фискальный чек»: канонизация + HMAC-подпись
--  • Outbox-паттерн для Kafka
--  • RLS-примеры
--  • Тестовые вставки и примеры вызовов (внизу, помечены DEMO)
-- --------------------------------------------------------------

-- ВАЖНО: статическая соль (pepper) НЕ хранится в БД. Её передаёт приложение
-- как параметр в функции (или задаёт через безопасный внешний секрет/ENV).

BEGIN;

-- ===============
-- Расширения
-- ===============
CREATE EXTENSION IF NOT EXISTS pgcrypto;   -- gen_random_uuid, crypt, gen_salt, hmac, pgp_* encrypt/decrypt
CREATE EXTENSION IF NOT EXISTS citext;     -- регистронезависимые строки (для email)

-- =====================
-- Схемы и настройки
-- =====================
CREATE SCHEMA IF NOT EXISTS bank;
CREATE SCHEMA IF NOT EXISTS audit;
CREATE SCHEMA IF NOT EXISTS integration;

SET search_path = bank, public;

-- =====================
-- Типы ENUM
-- =====================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'admin_role') THEN
        CREATE TYPE admin_role AS ENUM ('superadmin','operator','auditor','security');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'tx_type') THEN
        CREATE TYPE tx_type AS ENUM ('user_transfer','admin_credit','admin_debit','reward_credit','fee','reversal');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'tx_status') THEN
        CREATE TYPE tx_status AS ENUM ('pending','completed','reversed','failed');
    END IF;
END $$;

-- =====================
-- Пользователи и админы
-- =====================
CREATE TABLE IF NOT EXISTS users (
    user_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email             CITEXT NOT NULL UNIQUE,
    username          TEXT   NOT NULL UNIQUE,
    password_hash     TEXT   NOT NULL,                -- bcrypt(pepper || password, dynamic_salt)
    pepper_label      TEXT   NOT NULL DEFAULT 'v1',   -- версия/метка pepper (сам pepper хранится вне БД)
    is_active         BOOLEAN NOT NULL DEFAULT TRUE,
    totp_enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret_enc   BYTEA,                          -- pgp_sym_encrypt(secret, app_key)
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admins (
    admin_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL UNIQUE REFERENCES users(user_id) ON DELETE CASCADE,
    role              admin_role NOT NULL,
    created_by        UUID REFERENCES admins(admin_id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_users_created_at ON users(created_at);

-- =====================
-- Аккаунты и бухгалтерия
-- =====================
-- В проекте одна "валюта" (например, INS). Храним суммы в минимальных единицах (integer/bigint)
-- чтобы избежать ошибок округления (1 INS = 100 минимальных единиц, договоритесь в приложении).

CREATE TABLE IF NOT EXISTS accounts (
    account_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID REFERENCES users(user_id) ON DELETE CASCADE,
    kind              TEXT NOT NULL DEFAULT 'user',   -- 'user' | 'system'
    currency_code     CHAR(3) NOT NULL DEFAULT 'INS',
    current_balance   BIGINT NOT NULL DEFAULT 0,      -- хранится и поддерживается триггером
    status            TEXT NOT NULL DEFAULT 'active', -- active | frozen | closed
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, currency_code, kind)
);

-- Транзакции (контейнер для проводок)
CREATE TABLE IF NOT EXISTS transactions (
    tx_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tx_type           tx_type NOT NULL,
    status            tx_status NOT NULL DEFAULT 'completed',
    initiated_by_user UUID REFERENCES users(user_id),
    initiated_by_admin UUID REFERENCES admins(admin_id),
    memo              TEXT,
    idempotency_key   TEXT UNIQUE, -- для защиты от повторов на уровне приложения
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Проводки (двойная запись): сумма по tx_id всегда должна давать 0
CREATE TABLE IF NOT EXISTS entries (
    entry_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tx_id             UUID NOT NULL REFERENCES transactions(tx_id) ON DELETE CASCADE,
    account_id        UUID NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    amount            BIGINT NOT NULL, -- >0 кредит на счёт, <0 дебет со счёта
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_entries_tx_id ON entries(tx_id);
CREATE INDEX IF NOT EXISTS idx_entries_account_id ON entries(account_id);

-- =====================
-- История/логирование и «фискальный чек»
-- =====================
CREATE TABLE IF NOT EXISTS receipts (
    receipt_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tx_id             UUID NOT NULL UNIQUE REFERENCES transactions(tx_id) ON DELETE CASCADE,
    issued_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    canonical_text    TEXT NOT NULL,                 -- канонизированная строка для подписи
    signature_hex     TEXT NOT NULL,                 -- HMAC-SHA256(canonical, secret)
    signature_alg     TEXT NOT NULL DEFAULT 'HMAC-SHA256'
);

-- Recovery-коды для 2FA (хранятся как bcrypt-хэши)
CREATE TABLE IF NOT EXISTS recovery_codes (
    code_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    code_hash         TEXT NOT NULL,                 -- crypt(pepper || code, gen_salt('bf'))
    used_at           TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Универсальный аудит изменений важных таблиц
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id          BIGSERIAL PRIMARY KEY,
    table_name        TEXT NOT NULL,
    action            TEXT NOT NULL,                 -- INSERT/UPDATE/DELETE
    at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    who               TEXT,                          -- session_user/application
    row_old           JSONB,
    row_new           JSONB
);

-- =====================
-- OUTBOX для Kafka (паттерн надёжной публикации)
-- =====================
SET search_path = integration, public;

CREATE TABLE IF NOT EXISTS outbox (
    event_id          BIGSERIAL PRIMARY KEY,
    topic             TEXT NOT NULL,
    aggregate_type    TEXT NOT NULL,
    aggregate_id      UUID NOT NULL,
    event_type        TEXT NOT NULL,
    payload           JSONB NOT NULL,
    occurred_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at      TIMESTAMPTZ,
    status            TEXT NOT NULL DEFAULT 'pending', -- pending|sent|failed
    last_error        TEXT
);

CREATE INDEX IF NOT EXISTS idx_outbox_status ON outbox(status, occurred_at);

-- Вернём search_path к bank
SET search_path = bank, public;

-- =====================
-- ФУНКЦИИ: пароль, 2FA, бухгалтерия, чек, outbox
-- =====================

-- Хэширование пароля: bcrypt с динамической солью и статическим перцем (pepper)
CREATE OR REPLACE FUNCTION fn_hash_password(p_pwd TEXT, p_pepper TEXT)
RETURNS TEXT LANGUAGE sql AS $$
    SELECT crypt(p_pepper || p_pwd, gen_salt('bf', 12));
$$;

CREATE OR REPLACE FUNCTION fn_verify_password(p_pwd TEXT, p_pepper TEXT, p_hash TEXT)
RETURNS BOOLEAN LANGUAGE sql AS $$
    SELECT crypt(p_pepper || p_pwd, p_hash) = p_hash;
$$;

-- Утилита: обновление updated_at
CREATE OR REPLACE FUNCTION fn_touch_updated_at()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END; $$;

CREATE TRIGGER trg_users_touch
BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();

-- 2FA: сохранить/включить TOTP-секрет (приложение передаёт ключ шифрования)
-- ВАЖНО: ключ шифрования НЕ хранить в БД. Передавать параметром из приложения/секрет-хранилища.
CREATE OR REPLACE FUNCTION fn_enable_totp(p_user UUID, p_totp_secret TEXT, p_enc_key TEXT)
RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users
       SET totp_secret_enc = pgp_sym_encrypt(p_totp_secret, p_enc_key),
           totp_enabled = TRUE,
           updated_at = now()
     WHERE user_id = p_user;
END; $$;

CREATE OR REPLACE FUNCTION fn_disable_totp(p_user UUID)
RETURNS VOID LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users
       SET totp_secret_enc = NULL,
           totp_enabled = FALSE,
           updated_at = now()
     WHERE user_id = p_user;
END; $$;

-- Recovery-коды: сгенерированные коды хэшируются (pepper + bcrypt)
CREATE OR REPLACE FUNCTION fn_store_recovery_code(p_user UUID, p_code TEXT, p_pepper TEXT)
RETURNS UUID LANGUAGE plpgsql AS $$
DECLARE v_id UUID;
BEGIN
    INSERT INTO recovery_codes(user_id, code_hash)
    VALUES (p_user, crypt(p_pepper || p_code, gen_salt('bf', 12)))
    RETURNING code_id INTO v_id;
    RETURN v_id;
END; $$;

CREATE OR REPLACE FUNCTION fn_consume_recovery_code(p_user UUID, p_code TEXT, p_pepper TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE v_row recovery_codes%ROWTYPE;
BEGIN
    SELECT * INTO v_row
      FROM recovery_codes
     WHERE user_id = p_user AND used_at IS NULL
     ORDER BY created_at ASC
     LIMIT 100; -- перебор ограниченный; реально лучше искать все и проверять по месту

    IF FOUND THEN
        IF crypt(p_pepper || p_code, v_row.code_hash) = v_row.code_hash THEN
            UPDATE recovery_codes SET used_at = now() WHERE code_id = v_row.code_id;
            RETURN TRUE;
        END IF;
    END IF;
    RETURN FALSE;
END; $$;

-- Регистрация пользователя + создание пользовательского счёта
CREATE OR REPLACE FUNCTION fn_register_user(
    p_email CITEXT,
    p_username TEXT,
    p_password TEXT,
    p_pepper TEXT,
    OUT o_user_id UUID,
    OUT o_account_id UUID
) RETURNS RECORD LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO users(email, username, password_hash)
    VALUES (p_email, p_username, fn_hash_password(p_password, p_pepper))
    RETURNING user_id INTO o_user_id;

    INSERT INTO accounts(user_id, kind)
    VALUES (o_user_id, 'user')
    RETURNING account_id INTO o_account_id;
END; $$;

-- Баланс: триггер применяет суммы проводок к счёту
CREATE OR REPLACE FUNCTION fn_apply_entry_balance()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE accounts SET current_balance = current_balance + NEW.amount
         WHERE account_id = NEW.account_id;
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE accounts SET current_balance = current_balance - OLD.amount
         WHERE account_id = OLD.account_id;
        RETURN OLD;
    ELSE
        RAISE EXCEPTION 'UPDATE проводок запрещён';
    END IF;
END; $$;

CREATE TRIGGER trg_entries_apply_balance_ins
AFTER INSERT ON entries
FOR EACH ROW EXECUTE FUNCTION fn_apply_entry_balance();

CREATE TRIGGER trg_entries_apply_balance_del
AFTER DELETE ON entries
FOR EACH ROW EXECUTE FUNCTION fn_apply_entry_balance();

-- Запрет обновления проводок
CREATE OR REPLACE FUNCTION fn_forbid_entries_update()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'UPDATE проводок запрещён';
END; $$;

CREATE TRIGGER trg_entries_forbid_update
BEFORE UPDATE ON entries
FOR EACH ROW EXECUTE FUNCTION fn_forbid_entries_update();

-- Проверка сбалансированности транзакции (сумма amount по tx_id == 0)
CREATE OR REPLACE FUNCTION fn_check_tx_balanced()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE v_tx UUID; v_sum BIGINT;
BEGIN
    v_tx := COALESCE(NEW.tx_id, OLD.tx_id);
    SELECT COALESCE(SUM(amount),0) INTO v_sum FROM entries WHERE tx_id = v_tx;
    IF v_sum <> 0 THEN
        RAISE EXCEPTION 'Транзакция % не сбалансирована (сумма=%).', v_tx, v_sum;
    END IF;
    RETURN NULL;
END; $$;

-- CONSTRAINT TRIGGER (отложенная проверка на COMMIT)
CREATE CONSTRAINT TRIGGER ctr_tx_balanced
AFTER INSERT OR UPDATE OR DELETE ON entries
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION fn_check_tx_balanced();

-- Перевод между счетами (без комиссий). Предполагается SERIALIZABLE в приложении или здесь.
CREATE OR REPLACE FUNCTION fn_transfer_between_accounts(
    p_from_account UUID,
    p_to_account   UUID,
    p_amount       BIGINT,
    p_initiator_user UUID,
    p_memo         TEXT,
    p_idempotency_key TEXT DEFAULT NULL
) RETURNS UUID LANGUAGE plpgsql AS $$
DECLARE v_tx UUID; v_from_bal BIGINT; v_from_status TEXT; v_to_status TEXT;
BEGIN
    IF p_amount <= 0 THEN RAISE EXCEPTION 'Сумма должна быть > 0'; END IF;

    -- Блокировка счетов для корректных проверок
    SELECT current_balance, status INTO v_from_bal, v_from_status FROM accounts WHERE account_id = p_from_account FOR UPDATE;
    SELECT status INTO v_to_status FROM accounts WHERE account_id = p_to_account FOR UPDATE;

    IF v_from_status <> 'active' OR v_to_status <> 'active' THEN
        RAISE EXCEPTION 'Один из счетов не активен';
    END IF;

    IF v_from_bal < p_amount THEN
        RAISE EXCEPTION 'Недостаточно средств';
    END IF;

    INSERT INTO transactions(tx_type, status, initiated_by_user, memo, idempotency_key)
    VALUES ('user_transfer','completed', p_initiator_user, p_memo, p_idempotency_key)
    RETURNING tx_id INTO v_tx;

    -- Дебет со счёта отправителя (отрицательная сумма)
    INSERT INTO entries(tx_id, account_id, amount) VALUES (v_tx, p_from_account, -p_amount);
    -- Кредит на счёт получателя (положительная сумма)
    INSERT INTO entries(tx_id, account_id, amount) VALUES (v_tx, p_to_account,   p_amount);

    -- Outbox-событие для Kafka
    PERFORM integration.fn_enqueue_tx_event(v_tx);

    RETURN v_tx;
END; $$;

-- Админское зачисление/списание через системный счёт "казначейства"
CREATE OR REPLACE FUNCTION fn_admin_adjust(
    p_treasury_account UUID,
    p_target_account   UUID,
    p_amount           BIGINT,          -- положительное значение
    p_admin            UUID,
    p_memo             TEXT,
    p_credit           BOOLEAN          -- TRUE: зачисление пользователю, FALSE: списание у пользователя
) RETURNS UUID LANGUAGE plpgsql AS $$
DECLARE v_tx UUID;
BEGIN
    IF p_amount <= 0 THEN RAISE EXCEPTION 'Сумма должна быть > 0'; END IF;

    INSERT INTO transactions(tx_type, status, initiated_by_admin, memo)
    VALUES (CASE WHEN p_credit THEN 'admin_credit' ELSE 'admin_debit' END,
            'completed', p_admin, p_memo)
    RETURNING tx_id INTO v_tx;

    IF p_credit THEN
        -- Казначейство -> Пользователь
        INSERT INTO entries(tx_id, account_id, amount) VALUES (v_tx, p_treasury_account, -p_amount);
        INSERT INTO entries(tx_id, account_id, amount) VALUES (v_tx, p_target_account,    p_amount);
    ELSE
        -- Пользователь -> Казначейство
        INSERT INTO entries(tx_id, account_id, amount) VALUES (v_tx, p_target_account,   -p_amount);
        INSERT INTO entries(tx_id, account_id, amount) VALUES (v_tx, p_treasury_account,  p_amount);
    END IF;

    PERFORM integration.fn_enqueue_tx_event(v_tx);
    RETURN v_tx;
END; $$;

-- Фискальный чек: канонизация и HMAC-подпись (секрет передаёт приложение)
CREATE OR REPLACE FUNCTION fn_issue_receipt(p_tx UUID, p_secret TEXT)
RETURNS UUID LANGUAGE plpgsql AS $$
DECLARE v_can TEXT; v_sig TEXT; v_id UUID; v_type tx_type; v_created TIMESTAMPTZ; v_amount BIGINT;
BEGIN
    SELECT t.tx_type, t.created_at INTO v_type, v_created FROM transactions t WHERE t.tx_id = p_tx;
    IF NOT FOUND THEN RAISE EXCEPTION 'Не найдена транзакция %', p_tx; END IF;

    -- Каноническая строка: tx_id|ts|type|amount_total_credited
    SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount ELSE 0 END),0)
      INTO v_amount FROM entries WHERE tx_id = p_tx;

    v_can := 'tx='||p_tx::TEXT||'|ts='||to_char(v_created,'YYYY-MM-DD"T"HH24:MI:SSOF')||'|type='||v_type::TEXT||'|amt='||v_amount::TEXT;
    v_sig := encode(hmac(v_can, p_secret, 'sha256'),'hex');

    INSERT INTO receipts(tx_id, canonical_text, signature_hex)
    VALUES (p_tx, v_can, v_sig)
    ON CONFLICT (tx_id) DO UPDATE SET canonical_text = EXCLUDED.canonical_text, signature_hex = EXCLUDED.signature_hex
    RETURNING receipt_id INTO v_id;

    RETURN v_id;
END; $$;

-- ===== Outbox: функция-обёртка (запись события) =====
SET search_path = integration, public;

CREATE OR REPLACE FUNCTION fn_enqueue_tx_event(p_tx UUID)
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE v_payload JSONB;
BEGIN
    -- Собираем полезную нагрузку (минимально необходимую)
    v_payload := jsonb_build_object('tx_id', p_tx::TEXT);
    INSERT INTO outbox(topic, aggregate_type, aggregate_id, event_type, payload)
    VALUES ('bank.transactions', 'transaction', p_tx, 'TransactionCreated', v_payload);
END; $$;

-- Вернуть search_path к bank
SET search_path = bank, public;

-- ===== Триггер для аудита обобщённый =====
CREATE OR REPLACE FUNCTION audit.fn_generic_audit()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO audit_log(table_name, action, who, row_old, row_new)
    VALUES (TG_TABLE_NAME, TG_OP, current_user,
            CASE WHEN TG_OP IN ('UPDATE','DELETE') THEN to_jsonb(OLD) END,
            CASE WHEN TG_OP IN ('UPDATE','INSERT') THEN to_jsonb(NEW) END);
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END; $$;

CREATE TRIGGER trg_audit_users
AFTER INSERT OR UPDATE OR DELETE ON users
FOR EACH ROW EXECUTE FUNCTION audit.fn_generic_audit();

CREATE TRIGGER trg_audit_admins
AFTER INSERT OR UPDATE OR DELETE ON admins
FOR EACH ROW EXECUTE FUNCTION audit.fn_generic_audit();

CREATE TRIGGER trg_audit_accounts
AFTER INSERT OR UPDATE OR DELETE ON accounts
FOR EACH ROW EXECUTE FUNCTION audit.fn_generic_audit();

CREATE TRIGGER trg_audit_transactions
AFTER INSERT OR UPDATE OR DELETE ON transactions
FOR EACH ROW EXECUTE FUNCTION audit.fn_generic_audit();

-- По entries аудит обычно избыточен (много записей), включите при необходимости
-- CREATE TRIGGER trg_audit_entries ...

-- =====================
-- RLS (Row-Level Security) — пример для чтения своих счетов
-- =====================
-- Приложение должно устанавливать текущего пользователя через GUC:
-- SELECT set_config('app.current_user_id', '<uuid>', false);

ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION fn_current_user_uuid()
RETURNS UUID LANGUAGE sql AS $$
    SELECT NULLIF(current_setting('app.current_user_id', true),'')::uuid;
$$;

DROP POLICY IF EXISTS pol_accounts_select_own ON accounts;
CREATE POLICY pol_accounts_select_own ON accounts
FOR SELECT USING (user_id = fn_current_user_uuid());

-- RLS для users/transactions добавляйте по мере необходимости

-- =====================
-- Инициализация системного счёта «Казначейство»
-- =====================
-- Создайте отдельного системного пользователя/счёт для эмиссии/списаний администраторами
DO $$
DECLARE v_sys_user UUID; v_sys_acc UUID;
BEGIN
    -- если нет системного юзера, создадим (пароль-заглушка; доступ к нему приложением не давать)
    IF NOT EXISTS (SELECT 1 FROM users WHERE username = 'system') THEN
        INSERT INTO users(email, username, password_hash, is_active)
        VALUES ('system@local', 'system', crypt('not_usable_password', gen_salt('bf', 12)), FALSE)
        RETURNING user_id INTO v_sys_user;
    ELSE
        SELECT user_id INTO v_sys_user FROM users WHERE username='system' LIMIT 1;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM accounts WHERE user_id = v_sys_user AND kind='system') THEN
        INSERT INTO accounts(user_id, kind)
        VALUES (v_sys_user, 'system')
        RETURNING account_id INTO v_sys_acc;
    END IF;
END $$;

COMMIT;

-- =====================
-- DEMO: Быстрые проверки (раскомментируйте и выполните по шагам)
-- =====================
-- BEGIN;
-- SELECT * FROM fn_register_user('alice@example.com','alice','Password1!','pepper-demo');
-- SELECT * FROM fn_register_user('bob@example.com','bob','Password1!','pepper-demo');
-- -- Найдём аккаунты Alice и Bob
-- WITH a AS (
--   SELECT u.username, ac.account_id FROM users u JOIN accounts ac USING(user_id)
-- ) SELECT * FROM a;
-- -- Переведём 1000 минимальных единиц от Казначейства к Alice (зачисление адм.)
-- -- Найдём treasury
-- -- SELECT account_id FROM accounts WHERE kind='system' LIMIT 1;
-- -- SELECT fn_admin_adjust('<treasury_uuid>', '<alice_acc_uuid>', 1000, NULL, 'Initial credit', TRUE);
-- -- Перевод Alice -> Bob на 250
-- -- SELECT fn_transfer_between_accounts('<alice_acc_uuid>','<bob_acc_uuid>',250,NULL,'Gift',NULL);
-- -- Выписать чек на последний tx
-- -- SELECT fn_issue_receipt('<tx_uuid>','receipt-secret-demo');
-- COMMIT;
