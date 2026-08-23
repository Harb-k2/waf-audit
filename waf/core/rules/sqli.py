import re

SQLI_RULES = [
    # Strong boolean tautology patterns (e.g. OR 1=1, AND 5=5)
    {
        "name": "BOOLEAN_TAUTOLOGY",
        "pattern": re.compile(r"\b(?:or|and)\b\s*(\d+)\s*=\s*\1\b", re.I),
        "score": 7,
    },
    # Weaker numeric comparison without self‑reference (OR 2=3)
    {
        "name": "BOOLEAN_COMPARISON",
        "pattern": re.compile(r"\b(?:or|and)\b\s*\d+\s*=\s*\d+\b", re.I),
        "score": 4,
    },
    # Classic UNION SELECT
    {
        "name": "UNION_SELECT",
        "pattern": re.compile(r"union\s*select", re.I),
        "score": 7,
    },
    # Fuzzy UNION ... SELECT (any characters in between)
    {
        "name": "UNION_FUZZY",
        "pattern": re.compile(r"\bunion\b(?:\s|/\*[^*]*\*/){1,24}\bselect\b", re.I),
        "score": 7,
    },
    # Split UNION keyword (u n i o n)
    {
        "name": "UNION_SPLIT",
        "pattern": re.compile(r"u\s*n\s*i\s*o\s*n", re.I),
        "score": 6,
    },
    # UNION ALL SELECT (explicit variant)
    {
        "name": "UNION_ALL_SELECT",
        "pattern": re.compile(r"union\s+all\s+select", re.I),
        "score": 7,
    },
    # Time‑based injection: MySQL sleep / benchmark
    {
        "name": "TIME_BASED",
        "pattern": re.compile(r"sleep\s*\(|benchmark\s*\(", re.I),
        "score": 6,
    },
    # PostgreSQL pg_sleep
    {
        "name": "PG_SLEEP",
        "pattern": re.compile(r"\bpg_sleep\s*\(", re.I),
        "score": 6,
    },
    # Microsoft SQL Server WAITFOR DELAY
    {
        "name": "WAITFOR_DELAY",
        "pattern": re.compile(r"\bwaitfor\s+delay\b", re.I),
        "score": 6,
    },
    # SQL comments (--, #, /*)
    {
        "name": "SQL_COMMENT",
        "pattern": re.compile(r"(?:--\s|/\*|\*/|(?<!\w)#\s)", re.I),
        "score": 3,
    },
    # Quote immediately followed by a comment (e.g. admin' --)
    {
        "name": "QUOTE_COMMENT",
        "pattern": re.compile(r"['\"]\s*(?:--|#|/\*)", re.I),
        "score": 7,
    },
    # Quoted tautology (e.g. ' OR 'a'='a)
    {
        "name": "QUOTED_TAUTOLOGY",
        "pattern": re.compile(r"\b(?:or|and)\b\s*['\"][^'\"]*['\"]\s*=\s*['\"][^'\"]*['\"]", re.I),
        "score": 7,
    },
    # DROP TABLE statement
    {
        "name": "DROP_TABLE",
        "pattern": re.compile(r"\bdrop\s+table\b", re.I),
        "score": 7,
    },
    # ALTER TABLE statement
    {
        "name": "ALTER_TABLE",
        "pattern": re.compile(r"\balter\s+table\b", re.I),
        "score": 6,
    },
    # CREATE TABLE statement
    {
        "name": "CREATE_TABLE",
        "pattern": re.compile(r"\bcreate\s+table\b", re.I),
        "score": 5,
    },
    # INSERT INTO statement
    {
        "name": "INSERT_INTO",
        "pattern": re.compile(r"\binsert\s+into\b", re.I),
        "score": 6,
    },
    # DELETE FROM statement
    {
        "name": "DELETE_FROM",
        "pattern": re.compile(r"\bdelete\s+from\b", re.I),
        "score": 6,
    },
    # UPDATE ... SET statement
    {
        "name": "UPDATE_SET",
        "pattern": re.compile(r"\bupdate\s+\w+\s+set\b", re.I),
        "score": 6,
    },
    # SELECT ... FROM with optional wildcard (SELECT * FROM, SELECT column FROM)
    {
        "name": "SELECT_FROM",
        "pattern": re.compile(r"\bselect\s+\*?\s*from\b", re.I),
        "score": 5,
    },
    # ORDER BY numeric column (blind SQLi)
    {
        "name": "ORDER_BY_NUM",
        "pattern": re.compile(r"\border\s+by\s+\d+\b", re.I),
        "score": 5,
    },
    # ORDER BY numeric column followed by a SQL comment terminator
    {
        "name": "ORDER_BY_COMMENT",
        "pattern": re.compile(r"\border\s+by\s+\d+\b\s*(?:--|#|/\*)", re.I),
        "score": 7,
    },
    # Stacked queries (semi‑colon followed by dangerous keyword)
    {
        "name": "STACKED_QUERY",
        "pattern": re.compile(r";\s*(?:select|insert|delete|update|drop|create|alter|exec|truncate)\b", re.I),
        "score": 6,
    },
    # INFORMATION_SCHEMA probing
    {
        "name": "INFORMATION_SCHEMA",
        "pattern": re.compile(r"\binformation_schema\b", re.I),
        "score": 4,
    },
    # xp_cmdshell (command execution)
    {
        "name": "XP_CMDSHELL",
        "pattern": re.compile(r"\bxp_cmdshell\b", re.I),
        "score": 8,
    },
    # EXEC(...) or EXECUTE(...)
    {
        "name": "EXEC_PARENS",
        "pattern": re.compile(r"\bexec(?:ute)?\s*\(.*\)", re.I),
        "score": 5,
    },
    # INTO OUTFILE / DUMPFILE (MySQL file write)
    {
        "name": "OUTFILE",
        "pattern": re.compile(r"\binto\s+(outfile|dumpfile)\b", re.I),
        "score": 7,
    },
    # LOAD_FILE (MySQL file read)
    {
        "name": "LOAD_FILE",
        "pattern": re.compile(r"\bload_file\s*\(", re.I),
        "score": 6,
    },
    # CONCAT / GROUP_CONCAT (often used for data exfiltration)
    {
        "name": "CONCAT_FUNC",
        "pattern": re.compile(r"\bconcat\s*\(|group_concat\s*\(", re.I),
        "score": 3,
    },
    # Hex literal (0x...) – common in SQLi payloads
    {
        "name": "HEX_LITERAL",
        "pattern": re.compile(r"\b0x[0-9a-fA-F]+\b", re.I),
        "score": 3,
    },
    # CHAR() function with a numeric argument
    {
        "name": "CHAR_FUNC",
        "pattern": re.compile(r"\bchar\s*\(\s*\d+", re.I),
        "score": 4,
    },
    # CASE WHEN (used in blind boolean injection)
    {
        "name": "CASE_WHEN",
        "pattern": re.compile(r"\bcase\s+when\b", re.I),
        "score": 4,
    },
]


def detect_sqli(data: str):
    score = 0
    matches = []

    for rule in SQLI_RULES:
        if rule["pattern"].search(data):
            score += rule["score"]
            matches.append(rule["name"])

    return score, matches
