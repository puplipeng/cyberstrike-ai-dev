-- Passive framework classification. Local historical evidence is data, never source code.
CREATE TABLE IF NOT EXISTS asset_framework_evidence (
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    framework TEXT NOT NULL CHECK (framework IN ('HZero','Casdoor')),
    relation TEXT NOT NULL DEFAULT 'framework' CHECK (relation IN ('framework','integration')),
    evidence TEXT NOT NULL,
    PRIMARY KEY (hostname,port,framework,relation)
);

CREATE OR REPLACE FUNCTION asset_framework_tags(host_value TEXT, domain_value TEXT,
    port_value INTEGER, protocol_value TEXT, title_value TEXT, server_value TEXT, tags_value TEXT)
RETURNS TEXT LANGUAGE plpgsql STABLE SET search_path FROM CURRENT AS $$
DECLARE
    clean_tags JSONB := '[]'::jsonb;
    tag TEXT;
    product TEXT;
    signal TEXT := coalesce(title_value,'') || ' ' || coalesce(server_value,'');
    asset_hostname TEXT := lower(rtrim(btrim(coalesce(nullif(domain_value,''),host_value)),'.'));
    evidence_kind TEXT;
    input_tags JSONB;
BEGIN
    input_tags := coalesce(nullif(tags_value,''),'[]')::jsonb;
    IF jsonb_typeof(input_tags) <> 'array' THEN RETURN tags_value; END IF;
    FOR tag IN SELECT jsonb_array_elements_text(input_tags) LOOP
        -- Reserved generated labels are recomputed, never used as evidence.
        IF tag ~ '^(框架:(HZero|Casdoor):(指纹匹配|历史报告|疑似)|关联:Casdoor:历史报告)$' THEN CONTINUE; END IF;
        clean_tags := clean_tags || jsonb_build_array(tag);
        IF tag ~* '^(技术|指纹|technology|fingerprint):' OR lower(tag) IN ('hzero','casdoor') THEN
            signal := signal || ' ' || tag;
        END IF;
    END LOOP;
    asset_hostname := regexp_replace(asset_hostname,'^[a-z][a-z0-9+.-]*://','','i');
    asset_hostname := split_part(split_part(split_part(asset_hostname,'/',1),'?',1),'#',1);
    asset_hostname := regexp_replace(asset_hostname,':[0-9]+$','');
    asset_hostname := rtrim(asset_hostname,'.');
    IF asset_hostname LIKE '%@%' THEN asset_hostname := ''; END IF;
    FOR product IN SELECT unnest(ARRAY['HZero','Casdoor']) LOOP
        evidence_kind := NULL;
        IF signal ~* ('(^|[^a-z0-9])' || product || '([^a-z0-9]|$)') THEN
            evidence_kind := '指纹匹配';
        ELSIF lower(coalesce(protocol_value,'')) IN ('','http','https') AND EXISTS (
            SELECT 1 FROM asset_framework_evidence e WHERE e.hostname=asset_hostname
              AND e.port=port_value AND e.framework=product AND e.relation='framework'
        ) THEN evidence_kind := '历史报告';
        ELSIF lower(coalesce(protocol_value,'')) IN ('','http','https') AND
            asset_hostname ~* ('(^|[.-])' || product || '([.-]|$)') THEN evidence_kind := '疑似';
        END IF;
        IF evidence_kind IS NOT NULL THEN
            clean_tags := clean_tags || jsonb_build_array('框架:' || product || ':' || evidence_kind);
        END IF;
    END LOOP;
    IF lower(coalesce(protocol_value,'')) IN ('','http','https') AND EXISTS (
        SELECT 1 FROM asset_framework_evidence e WHERE e.hostname=asset_hostname
          AND e.port=port_value AND e.framework='Casdoor' AND e.relation='integration'
    ) THEN clean_tags := clean_tags || jsonb_build_array('关联:Casdoor:历史报告'); END IF;
    RETURN clean_tags::text;
END $$;

CREATE OR REPLACE FUNCTION asset_framework_on_write() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    NEW.tags_json := asset_framework_tags(NEW.host,NEW.domain,NEW.port,NEW.protocol,NEW.title,NEW.server,NEW.tags_json);
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS assets_framework_on_write ON assets;
CREATE TRIGGER assets_framework_on_write BEFORE INSERT OR UPDATE OF host,domain,port,protocol,title,server,tags_json
    ON assets FOR EACH ROW EXECUTE FUNCTION asset_framework_on_write();
