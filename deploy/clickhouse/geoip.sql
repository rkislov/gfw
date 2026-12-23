-- Run once as the ClickHouse administrator. Replace gfw with the traffic database name.
-- Substitute {reader_password} privately with the dedicated read-only account password.
CREATE TABLE gfw.gfw_geo_ranges_a (network String, country String, generation UInt64)
ENGINE=MergeTree ORDER BY network;
CREATE TABLE gfw.gfw_geo_ranges_b AS gfw.gfw_geo_ranges_a ENGINE=MergeTree ORDER BY network;

CREATE DICTIONARY gfw.gfw_geoip_a (network String, country String, generation UInt64)
PRIMARY KEY network
SOURCE(CLICKHOUSE(USER 'gfw_geo_reader' PASSWORD '{reader_password}' DB 'gfw' TABLE 'gfw_geo_ranges_a'
  INVALIDATE_QUERY 'SELECT concat(toString(count()), toString(max(generation))) FROM gfw.gfw_geo_ranges_a'))
LAYOUT(IP_TRIE()) LIFETIME(15);

CREATE DICTIONARY gfw.gfw_geoip_b (network String, country String, generation UInt64)
PRIMARY KEY network
SOURCE(CLICKHOUSE(USER 'gfw_geo_reader' PASSWORD '{reader_password}' DB 'gfw' TABLE 'gfw_geo_ranges_b'
  INVALIDATE_QUERY 'SELECT concat(toString(count()), toString(max(generation))) FROM gfw.gfw_geo_ranges_b'))
LAYOUT(IP_TRIE()) LIFETIME(15);
