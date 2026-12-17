namespace NetLogEyes.Core.Storage;

internal static class Schema
{
    // 2: ips.sort_key (IpRange.SortKey), so addresses sort by value.
    // 3: requests.label (the visitor's effective label, copied so queries
    //    needn't join visitors) and visits.exit_uri_id. Filled by Recheck:
    //    RulesVersion 3 makes every older site need one.
    // 4: uris.type (UriTypes.Of, the raw log's Type column), worked out
    //    once per distinct path; meta "uri_types" holds UriTypes.Version.
    // 5: uris.threat and queries.threat (ThreatSignals.Detect, the raw log's
    //    Threat signal), worked out once per distinct URL and query string;
    //    '' means computed-and-clean, NULL means not computed yet; meta
    //    "threat_rules" holds ThreatSignals.Version.
    // 6: cve_targets, the CVEs each distinct request looks like a probe for
    //    (LogStore.Cves.cs); meta "cve_signatures" names the signatures used.
    //    Later, with no new version (an index changes no column): the attack
    //    index on requests and the threat indexes on uris and queries
    //    (LogStore.Attacks.cs), added when missing.
    // 7: ips.country (Geo.CountryTable), the address's country, worked out
    //    once per address: a two-letter code, "LAN", '' for none, or NULL
    //    for not worked out yet (no country file, or an older version added
    //    it). Meta "geo_file" names the file they came from; a partial index
    //    on the NULL rows (LogStore.Countries.cs) finds the ones still to do.
    public const int Version = 7;

    // Long text values (IPs, URLs, agents, referrers) are stored once in a
    // dictionary table and referenced by id. That keeps the database small
    // and makes "search one column" fast: it searches the distinct values,
    // not every request.
    public const string Create = """
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

        CREATE TABLE IF NOT EXISTS sites (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            own_hosts TEXT
        );

        CREATE TABLE IF NOT EXISTS sources (
            id INTEGER PRIMARY KEY,
            site_id INTEGER NOT NULL REFERENCES sites(id),
            path TEXT NOT NULL,
            format TEXT NOT NULL,
            UNIQUE (site_id, path)
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY,
            source_id INTEGER NOT NULL REFERENCES sources(id),
            name TEXT NOT NULL,
            offset INTEGER NOT NULL DEFAULT 0,
            line_no INTEGER NOT NULL DEFAULT 0,
            state TEXT,
            fields TEXT,
            UNIQUE (source_id, name)
        );

        CREATE TABLE IF NOT EXISTS ips (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE, sort_key BLOB, country TEXT);
        CREATE TABLE IF NOT EXISTS uris (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE, type TEXT, threat TEXT);
        CREATE TABLE IF NOT EXISTS queries (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE, threat TEXT);
        CREATE TABLE IF NOT EXISTS agents (
            id INTEGER PRIMARY KEY,
            text TEXT NOT NULL UNIQUE,
            browser TEXT NOT NULL,
            browser_version TEXT NOT NULL,
            os TEXT NOT NULL,
            device TEXT NOT NULL,
            kind INTEGER NOT NULL,
            bot_name TEXT
        );
        CREATE TABLE IF NOT EXISTS referers (
            id INTEGER PRIMARY KEY,
            text TEXT NOT NULL UNIQUE,
            host TEXT,
            category TEXT NOT NULL
        );

        -- One visitor = one IP address + one user agent.
        CREATE TABLE IF NOT EXISTS visitors (
            id INTEGER PRIMARY KEY,
            site_id INTEGER NOT NULL,
            ip_id INTEGER NOT NULL,
            agent_id INTEGER NOT NULL,
            label INTEGER NOT NULL DEFAULT 1,
            reason TEXT,
            override_label INTEGER,
            requests INTEGER NOT NULL DEFAULT 0,
            pages INTEGER NOT NULL DEFAULT 0,
            assets INTEGER NOT NULL DEFAULT 0,
            first_ts INTEGER,
            last_ts INTEGER,
            UNIQUE (site_id, ip_id, agent_id)
        );

        -- The user's visitor flags, for every site: a copy of the flags file
        -- (LogStore.Flags.cs). agent NULL = the whole address.
        CREATE TABLE IF NOT EXISTS flags (
            id INTEGER PRIMARY KEY,
            ip TEXT NOT NULL,
            ip_key BLOB NOT NULL,
            agent TEXT,
            label INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_flags_ip ON flags(ip_key);

        -- Only the path + query + method combinations that match a CVE
        -- signature. query_id 0 = no query string.
        CREATE TABLE IF NOT EXISTS cve_targets (
            uri_id INTEGER NOT NULL,
            query_id INTEGER NOT NULL,
            method TEXT NOT NULL,
            cves TEXT NOT NULL,
            severity TEXT NOT NULL,
            PRIMARY KEY (uri_id, query_id, method)
        ) WITHOUT ROWID;

        """ + VisitsTable + RequestsTable + BaseRequestsIndexes + VisitsIndexes;

    // A visit's id is the id of its first request.
    public const string VisitsTable = """
    CREATE TABLE IF NOT EXISTS visits (
        id INTEGER PRIMARY KEY,
        visitor_id INTEGER NOT NULL,
        start_ts INTEGER NOT NULL,
        end_ts INTEGER NOT NULL,
        requests INTEGER NOT NULL,
        pages INTEGER NOT NULL,
        entry_uri_id INTEGER,
        entry_referer_id INTEGER,
        exit_uri_id INTEGER
    );

    """;

    public const string VisitsIndexes = """
    CREATE INDEX IF NOT EXISTS ix_visits_visitor ON visits(visitor_id);
    CREATE INDEX IF NOT EXISTS ix_visits_start ON visits(start_ts);

    """;

    // The requests and visits tables and their indexes on their own, so
    // Recheck can build them again with exactly the definitions a fresh
    // database gets (LogStore.RebuildTables).
    public const string RequestsTable = """
    CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY,
        site_id INTEGER NOT NULL,
        file_id INTEGER NOT NULL,
        line_no INTEGER NOT NULL,
        offset INTEGER NOT NULL,
        length INTEGER NOT NULL,
        ts INTEGER NOT NULL,
        method TEXT NOT NULL,
        uri_id INTEGER NOT NULL,
        query_id INTEGER,
        ip_id INTEGER NOT NULL,
        agent_id INTEGER NOT NULL,
        referer_id INTEGER,
        status INTEGER NOT NULL,
        substatus INTEGER,
        win32 INTEGER,
        time_taken INTEGER,
        server_ip TEXT,
        port INTEGER,
        username TEXT,
        host TEXT,
        bytes_sent INTEGER,
        bytes_received INTEGER,
        extra TEXT,
        is_page INTEGER NOT NULL,
        is_asset INTEGER NOT NULL,
        is_probe INTEGER NOT NULL,
        visitor_id INTEGER NOT NULL,
        visit_id INTEGER,
        -- COALESCE(override_label, label) of the visitor, kept in step by
        -- VisitorClassifier and SetFlags (a copy, for speed).
        label INTEGER NOT NULL DEFAULT 1
    );

    """;

    // Every index on requests: what a rebuild makes (LogStore.RebuildTables).
    public const string RequestsIndexes = BaseRequestsIndexes + AttackIndex;

    public const string BaseRequestsIndexes = """
    CREATE INDEX IF NOT EXISTS ix_requests_site_ts ON requests(site_id, ts);
    CREATE INDEX IF NOT EXISTS ix_requests_visitor ON requests(visitor_id, ts);
    CREATE INDEX IF NOT EXISTS ix_requests_visit ON requests(visit_id);
    CREATE INDEX IF NOT EXISTS ix_requests_file ON requests(file_id);

    """;

    // The lines of a CVE or of a threatening query string, found by lookup
    // (LogStore.Attacks.cs): what a request matches depends only on its
    // path, query and method. A query string first, so lines with none
    // (NULL) sit together and a path's are found with "query_id IS NULL".
    // Not in Create: on a database with lines it takes a while to build, so
    // opening one never waits on it; EnsureAttackIndex adds it, with
    // progress. A new, empty database gets it at once.
    public const string AttackIndexName = "ix_requests_query_uri";
    public const string AttackIndex = $"""
    CREATE INDEX IF NOT EXISTS {AttackIndexName} ON requests(query_id, uri_id);

    """;
}
