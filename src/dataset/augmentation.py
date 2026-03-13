"""
Synthetic data augmentation for SQL injection detection.

Generates Juliet-style Java method body snippets by combining:
  - a data *source*  (how the user-controlled variable is obtained)
  - a SQL *sink*     (how it is used — safely or not)
  - a try-catch-finally *wrapper* matching Juliet's boilerplate

This structure ensures augmented snippets are in the same distribution as
the real Juliet entries after preprocessing.

Public API
----------
generate(n_safe, n_vuln, seed) -> List[Dict]
    Produce exactly n_safe safe and n_vuln vulnerable deduplicated entries.
"""

import random
from typing import List, Dict, Any


# ---------------------------------------------------------------------------
# Placeholder pools
# ---------------------------------------------------------------------------

_COLUMNS = [
    'id', 'name', 'email', 'username', 'token', 'role', 'phone', 'address',
    'code', 'ref', 'status', 'type', 'category', 'title', 'description',
    'firstName', 'lastName', 'login', 'password', 'slug', 'uuid', 'key',
]

_VARS = [
    # Juliet-style
    'data', 'userInput', 'param', 'value', 'input', 'raw', 'rawInput',
    # User identity
    'userId', 'username', 'password', 'email', 'login',
    'firstName', 'lastName', 'fullName', 'displayName', 'accountName', 'nickname',
    # Request / query parameters
    'searchQuery', 'keyword', 'filter', 'sortBy', 'term', 'request',
    'field', 'query', 'str', 'text', 'content',
    # IDs & references
    'productId', 'orderId', 'categoryId', 'sessionId', 'token',
    'itemId', 'recordId', 'refId', 'accountId', 'customerId',
    # Other common names
    'name', 'role', 'phone', 'address', 'category', 'status', 'code', 'ref',
]

_TABLES = [
    'users', 'accounts', 'products', 'orders', 'sessions', 'logs',
    'records', 'items', 'customers', 'employees', 'transactions',
    'messages', 'comments', 'categories', 'roles', 'tokens',
]

_SET_TYPES = ['String', 'String', 'String', 'Int', 'String', 'Long', 'String', 'String']

_CONN_VARS  = ['dbConnection', 'connection', 'conn', 'con', 'db']
_STMT_VARS  = ['sqlStatement', 'preparedStatement', 'stmt', 'pstmt', 'ps']
_RS_VARS    = ['resultSet', 'rs', 'result', 'results']


# ---------------------------------------------------------------------------
# Data sources — how the user-controlled variable is obtained
# Each template must contain {var}.
# ---------------------------------------------------------------------------

_DATA_SOURCES = [
    # stdin
    ('InputStreamReader readerInputStream = null; '
     'BufferedReader readerBuffered = null; '
     'try {{ readerInputStream = new InputStreamReader(System.in, "UTF-8"); '
     'readerBuffered = new BufferedReader(readerInputStream); '
     '{var} = readerBuffered.readLine(); }} '
     'catch (IOException exceptIO) {{ IO.logger.log(Level.WARNING, "Error with stream reading", exceptIO); }}'),

    # network socket
    ('Socket socket = null; '
     'BufferedReader readerBuffered = null; '
     'InputStreamReader readerInputStream = null; '
     'try {{ socket = new Socket("host.example.org", 39544); '
     'readerInputStream = new InputStreamReader(socket.getInputStream(), "UTF-8"); '
     'readerBuffered = new BufferedReader(readerInputStream); '
     '{var} = readerBuffered.readLine(); }} '
     'catch (IOException exceptIO) {{ IO.logger.log(Level.WARNING, "Error with stream reading", exceptIO); }}'),

    # environment variable
    '{var} = System.getenv("INPUT_{col}");',

    # system property
    '{var} = System.getProperty("app.{col}");',

    # servlet request parameter
    '{var} = request.getParameter("{col}");',

    # from a shared data vector (Juliet pattern)
    '{var} = dataVector.remove(2);',

    # from a static class field (Juliet pattern)
    '{var} = CWE89_SQL_Injection__{table}_{col}_data.data;',

    # from a Scanner on stdin
    ('Scanner sc = new Scanner(System.in); '
     '{var} = sc.nextLine();'),

    # from a Properties file
    ('Properties props = new Properties(); '
     'props.load(new FileInputStream("config.properties")); '
     '{var} = props.getProperty("{col}");'),

    # from an HTTP header
    '{var} = request.getHeader("X-{col}");',
]


# ---------------------------------------------------------------------------
# Safe sinks — PreparedStatement with bound parameters (?)
# Each template must contain {var}, {conn}, {stmt}, {rs}, {table}, {col}, {stype}.
# ---------------------------------------------------------------------------

_SAFE_SINKS = [
    # SELECT single param
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("select * from {table} where {col}=?"); '
     '{stmt}.set{stype}(1, {var}); '
     '{rs} = {stmt}.executeQuery(); '
     'IO.writeLine({rs}.getRow());'),

    # SELECT two params
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("select * from {table} where {col}=? and active=?"); '
     '{stmt}.set{stype}(1, {var}); '
     '{stmt}.setInt(2, 1); '
     '{rs} = {stmt}.executeQuery(); '
     'IO.writeLine({rs}.getRow());'),

    # SELECT LIKE
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("select * from {table} where {col} like ?"); '
     '{stmt}.setString(1, "%" + {var} + "%"); '
     '{rs} = {stmt}.executeQuery(); '
     'IO.writeLine({rs}.getRow());'),

    # SELECT COUNT
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("select count(*) from {table} where {col}=?"); '
     '{stmt}.set{stype}(1, {var}); '
     '{rs} = {stmt}.executeQuery(); '
     'if ({rs}.next()) {{ IO.writeLine({rs}.getInt(1)); }}'),

    # INSERT
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("insert into {table} ({col}) values (?)"); '
     '{stmt}.set{stype}(1, {var}); '
     'int rowCount = {stmt}.executeUpdate(); '
     'IO.writeLine("Updated " + rowCount + " rows successfully.");'),

    # UPDATE single field
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("update {table} set status=1 where {col}=?"); '
     '{stmt}.set{stype}(1, {var}); '
     'Boolean result = {stmt}.execute(); '
     'IO.writeLine("Updated: " + result);'),

    # UPDATE set value
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("update {table} set {col}=? where id=?"); '
     '{stmt}.set{stype}(1, {var}); '
     '{stmt}.setInt(2, 1); '
     '{stmt}.executeUpdate();'),

    # DELETE
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("delete from {table} where {col}=?"); '
     '{stmt}.set{stype}(1, {var}); '
     'int rowCount = {stmt}.executeUpdate(); '
     'IO.writeLine("Deleted " + rowCount + " rows.");'),

    # SELECT with ORDER BY
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("select id, name from {table} where {col}=? order by name"); '
     '{stmt}.set{stype}(1, {var}); '
     '{rs} = {stmt}.executeQuery(); '
     'IO.writeLine({rs}.getRow());'),

    # SELECT with JOIN
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement('
     '"select t.id from {table} t join roles r on t.role_id=r.id where t.{col}=?"); '
     '{stmt}.set{stype}(1, {var}); '
     '{rs} = {stmt}.executeQuery(); '
     'IO.writeLine({rs}.getRow());'),
]


# ---------------------------------------------------------------------------
# Vulnerable sinks — user input concatenated directly into SQL
# Each template must contain {var}, {conn}, {stmt}, {rs}, {table}, {col}.
# ---------------------------------------------------------------------------

_VULN_SINKS = [
    # execute() — INSERT concat
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'Boolean result = {stmt}.execute("insert into {table} (status) values (\'updated\') where {col}=\'"+{var}+"\'"); '
     'if (result) {{ IO.writeLine("Name, " + {var} + ", updated successfully"); }} '
     'else {{ IO.writeLine("Unable to update record: " + {var}); }}'),

    # executeUpdate() — INSERT concat
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'int rowCount = {stmt}.executeUpdate("insert into {table} ({col}) values (\'"+{var}+"\')"); '
     'IO.writeLine("Updated " + rowCount + " rows successfully.");'),

    # executeQuery() — SELECT concat
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{rs} = {stmt}.executeQuery("select * from {table} where {col}=\'"+{var}+"\'"); '
     'IO.writeLine({rs}.getRow());'),

    # executeQuery() — SELECT concat with active flag
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{rs} = {stmt}.executeQuery("select * from {table} where {col}=\'"+{var}+"\' and active=1"); '
     'IO.writeLine({rs}.getRow());'),

    # executeQuery() — SELECT LIKE concat
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{rs} = {stmt}.executeQuery("select * from {table} where {col} like \'%"+{var}+"%\'"); '
     'IO.writeLine({rs}.getRow());'),

    # executeUpdate() — UPDATE concat
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'int rowCount = {stmt}.executeUpdate("update {table} set status=1 where {col}=\'"+{var}+"\'"); '
     'IO.writeLine("Updated " + rowCount + " rows.");'),

    # executeUpdate() — DELETE concat
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'int rowCount = {stmt}.executeUpdate("delete from {table} where {col}=\'"+{var}+"\'"); '
     'IO.writeLine("Deleted " + rowCount + " rows.");'),

    # StringBuilder
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'StringBuilder sb = new StringBuilder("select * from {table} where {col}=\'"); '
     'sb.append({var}); sb.append("\'"); '
     '{rs} = {stmt}.executeQuery(sb.toString()); '
     'IO.writeLine({rs}.getRow());'),

    # String.format
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'String queryString = String.format("select * from {table} where {col}=\'%s\'", {var}); '
     '{rs} = {stmt}.executeQuery(queryString); '
     'IO.writeLine({rs}.getRow());'),

    # prepareStatement misuse (concat inside the string arg)
    ('{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("select * from {table} where {col}=\'"+{var}+"\'"); '
     '{rs} = {stmt}.executeQuery(); '
     'IO.writeLine({rs}.getRow());'),
]


# ---------------------------------------------------------------------------
# Juliet-style try-catch-finally wrapper
# Placeholders: {var_decl}, {conn}, {stmt}, {rs}, {source}, {sink}
# ---------------------------------------------------------------------------

_WRAPPER = (
    'String {var} = null; '
    'Connection {conn} = null; {stmt_type} {stmt} = null; ResultSet {rs} = null; '
    'try {{ '
    '{source} '
    '{sink} '
    '}} '
    'catch (SQLException exceptSql) {{ '
    'IO.logger.log(Level.WARNING, "Error getting database connection", exceptSql); '
    '}} '
    'finally {{ '
    'try {{ if ({rs} != null) {{ {rs}.close(); }} }} '
    'catch (SQLException exceptSql) {{ IO.logger.log(Level.WARNING, "Error closing ResultSet", exceptSql); }} '
    'try {{ if ({stmt} != null) {{ {stmt}.close(); }} }} '
    'catch (SQLException exceptSql) {{ IO.logger.log(Level.WARNING, "Error closing Statement", exceptSql); }} '
    'try {{ if ({conn} != null) {{ {conn}.close(); }} }} '
    'catch (SQLException exceptSql) {{ IO.logger.log(Level.WARNING, "Error closing Connection", exceptSql); }} '
    '}}'
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _fill(template: str, **kwargs) -> str:
    """Fill a template; silently ignore unused keys."""
    try:
        return template.format(**kwargs)
    except KeyError:
        # Some source templates don't use all keys — that's fine
        return template.format_map({k: '{' + k + '}' for k in
                                    set(__import__('re').findall(r'\{(\w+)\}', template))
                                    if k not in kwargs} | kwargs)


def generate(n_safe: int, n_vuln: int, seed: int = 42) -> List[Dict[str, Any]]:
    """Generate Juliet-style safe and vulnerable Java snippets.

    Each entry combines a random data source + SQL sink wrapped in
    Juliet's try-catch-finally boilerplate. Deduplicates on exact text.

    Args:
        n_safe: Number of safe entries to generate.
        n_vuln: Number of vulnerable entries to generate.
        seed:   Random seed for reproducibility.

    Returns:
        Deduplicated list of dicts with keys 'code_snippet' and 'is_vulnerable'.
    """
    random.seed(seed)
    rows: List[Dict[str, Any]] = []

    for i in range(n_safe):
        source_tpl = _DATA_SOURCES[i % len(_DATA_SOURCES)]
        sink_tpl   = _SAFE_SINKS[i % len(_SAFE_SINKS)]

        var   = random.choice(_VARS)
        col   = random.choice(_COLUMNS)
        table = random.choice(_TABLES)
        stype = random.choice(_SET_TYPES)
        conn  = random.choice(_CONN_VARS)
        stmt  = random.choice(_STMT_VARS)
        rs    = random.choice(_RS_VARS)

        source = _fill(source_tpl, var=var, col=col, table=table)
        sink   = _fill(sink_tpl,   var=var, col=col, table=table, stype=stype,
                       conn=conn, stmt=stmt, rs=rs)
        snippet = _WRAPPER.format(
            var=var, conn=conn, stmt=stmt, rs=rs,
            stmt_type='PreparedStatement',
            source=source, sink=sink,
        )
        rows.append({'code_snippet': snippet, 'is_vulnerable': 0})

    for i in range(n_vuln):
        source_tpl = _DATA_SOURCES[i % len(_DATA_SOURCES)]
        sink_tpl   = _VULN_SINKS[i % len(_VULN_SINKS)]

        var   = random.choice(_VARS)
        col   = random.choice(_COLUMNS)
        table = random.choice(_TABLES)
        conn  = random.choice(_CONN_VARS)
        stmt  = random.choice(_STMT_VARS)
        rs    = random.choice(_RS_VARS)

        source = _fill(source_tpl, var=var, col=col, table=table)
        sink   = _fill(sink_tpl,   var=var, col=col, table=table,
                       conn=conn, stmt=stmt, rs=rs)
        snippet = _WRAPPER.format(
            var=var, conn=conn, stmt=stmt, rs=rs,
            stmt_type='Statement',
            source=source, sink=sink,
        )
        rows.append({'code_snippet': snippet, 'is_vulnerable': 1})

    seen: set = set()
    unique = []
    for row in rows:
        key = row['code_snippet']
        if key not in seen:
            seen.add(key)
            unique.append(row)

    return unique
