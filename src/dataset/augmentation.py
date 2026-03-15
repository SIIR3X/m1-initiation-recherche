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

_CONN_VARS = ['dbConnection', 'connection', 'conn', 'con', 'db']
_STMT_VARS = ['sqlStatement', 'preparedStatement', 'stmt', 'pstmt', 'ps']
_RS_VARS = ['resultSet', 'rs', 'result', 'results']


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

    # DELETE with explicit SQL variable
    ('String safeSql = "delete from {table} where {col}=?"; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement(safeSql); '
     '{stmt}.set{stype}(1, {var}); '
     '{stmt}.executeUpdate();'),

    # UPDATE with 3 parameters and extra local noise
    ('String normalized = {var} == null ? "" : {var}.trim(); '
     'String safeSql = "update {table} set {col}=?, status=? where id=?"; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement(safeSql); '
     '{stmt}.setString(1, normalized); '
     '{stmt}.setInt(2, 1); '
     '{stmt}.setInt(3, 7); '
     '{stmt}.executeUpdate();'),

    # executeBatch with PreparedStatement
    ('String[] values = new String[] {{ {var}, {var} + "_backup" }}; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.prepareStatement("insert into {table} ({col}) values (?)"); '
     'for (int i = 0; i < values.length; i++) {{ '
     '{stmt}.setString(1, values[i]); '
     '{stmt}.addBatch(); }} '
     '{stmt}.executeBatch();'),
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

    # dynamic SQL variable executed later
    ('String sql = "select * from {table} where {col}=\'" + {var} + "\'"; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{rs} = {stmt}.executeQuery(sql); '
     'IO.writeLine({rs}.getRow());'),

    # dynamic query variable executed later
    ('String query = "select * from {table} where {col}=\'" + {var} + "\'"; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{rs} = {stmt}.executeQuery(query); '
     'IO.writeLine({rs}.getRow());'),

    # dynamic delete variable executed later
    ('String deleteSql = "delete from {table} where {col}=\'" + {var} + "\'"; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{stmt}.executeUpdate(deleteSql);'),

    # dynamic generic query variable executed later
    ('String query = "delete from {table} where {col}=\'" + {var} + "\'"; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{stmt}.executeUpdate(query);'),

    # addBatch on raw concatenated string
    ('String[] batchValues = new String[] {{ {var}, {var} + "_alt" }}; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'for (int i = 0; i < batchValues.length; i++) {{ '
     '{stmt}.addBatch("update {table} set status=1 where {col}=\'" + batchValues[i] + "\'"); }} '
     '{stmt}.executeBatch();'),

    # addBatch via dynamic sql variable
    ('String[] batchValues = new String[] {{ {var}, {var} + "_shadow" }}; '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     'for (int i = 0; i < batchValues.length; i++) {{ '
     'String sql = "delete from {table} where {col}=\'" + batchValues[i] + "\'"; '
     '{stmt}.addBatch(sql); }} '
     '{stmt}.executeBatch();'),

    # StringBuilder then assigned to variable
    ('StringBuilder sqlBuilder = new StringBuilder("select * from {table} where {col}=\'"); '
     'sqlBuilder.append({var}); '
     'sqlBuilder.append("\' order by id"); '
     'String builtSql = sqlBuilder.toString(); '
     '{conn} = IO.getDBConnection(); '
     '{stmt} = {conn}.createStatement(); '
     '{rs} = {stmt}.executeQuery(builtSql); '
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

_MIXED_PATTERNS = [
    ('V', 'S'),
    ('S', 'V'),
    ('V', 'V', 'S'),
    ('V', 'S', 'V'),
    ('S', 'V', 'V'),
    ('S', 'S', 'S', 'V'),
    ('S', 'S', 'V', 'S'),
    ('S', 'V', 'S', 'S'),
    ('V', 'S', 'S', 'S'),
    ('S', 'S', 'V', 'V'),
    ('V', 'S', 'S', 'V'),
]

_NOISE_BLOCKS = [
    'int retryCount = 0; while (retryCount < 1) {{ retryCount++; }}',
    'boolean shouldAudit = true; if (shouldAudit) {{ IO.writeLine("audit"); }}',
    'String normalizedInput = {var} == null ? "" : {var}.trim();',
    'for (int auditIndex = 0; auditIndex < 1; auditIndex++) {{ IO.writeLine(auditIndex); }}',
    'if ({var} != null && {var}.length() > 0) {{ IO.writeLine({var}); }}',
]

_SAFE_FAMILIES = {
    'safe_select_basic': [0, 3, 8, 9],
    'safe_select_like': [2],
    'safe_insert': [4],
    'safe_update_basic': [5, 6, 11],
    'safe_delete_prepared': [7, 10],
    'safe_batch_prepared': [12],
}

_VULN_FAMILIES = {
    'vuln_insert_inline': [0, 1],
    'vuln_select_inline': [2, 3],
    'vuln_like_inline': [4],
    'vuln_update_inline': [5],
    'vuln_delete_inline': [6],
    'vuln_stringbuilder': [7, 16],
    'vuln_format': [8],
    'vuln_prepare_misuse': [9],
    'vuln_dynamic_select_var': [10, 11],
    'vuln_dynamic_delete_var': [12, 13],
    'vuln_batch_inline': [14],
    'vuln_batch_sql_var': [15],
}

_SAFE_FAMILY_SCHEDULE = [
    'safe_select_basic',
    'safe_update_basic',
    'safe_delete_prepared',
    'safe_insert',
    'safe_select_like',
    'safe_select_basic',
    'safe_update_basic',
    'safe_batch_prepared',
    'safe_delete_prepared',
    'safe_select_basic',
]

_VULN_FAMILY_SCHEDULE = [
    'vuln_select_inline',
    'vuln_delete_inline',
    'vuln_update_inline',
    'vuln_like_inline',
    'vuln_dynamic_select_var',
    'vuln_dynamic_delete_var',
    'vuln_stringbuilder',
    'vuln_format',
    'vuln_prepare_misuse',
    'vuln_batch_inline',
    'vuln_batch_sql_var',
    'vuln_batch_inline',
    'vuln_dynamic_delete_var',
    'vuln_dynamic_select_var',
    'vuln_dynamic_delete_var',
    'vuln_select_inline',
    'vuln_delete_inline',
    'vuln_update_inline',
    'vuln_like_inline',
    'vuln_insert_inline',
]

_MIXED_FAMILY_SCHEDULE = [
    ('S', 'V'),
    ('S', 'V'),
    ('S', 'V'),
    ('V', 'S'),
    ('V', 'V', 'S'),
    ('S', 'S', 'V'),
    ('S', 'S', 'V'),
    ('S', 'S', 'V'),
    ('V', 'S', 'S'),
    ('S', 'V', 'S', 'S'),
    ('S', 'V', 'S', 'S'),
    ('V', 'S', 'S', 'V'),
    ('S', 'S', 'V', 'S'),
]

_SINK_WRAPPER = (
    'Connection {conn} = null; {stmt_type} {stmt} = null; ResultSet {rs} = null; '
    'try {{ {sink} }} '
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

def _fill(template: str, **kwargs) -> str:
    """Fill a template; silently ignore unused keys."""
    try:
        return template.format(**kwargs)
    except KeyError:
        # Some source templates don't use all keys — that's fine
        return template.format_map({k: '{' + k + '}' for k in
                                    set(__import__('re').findall(r'\{(\w+)\}', template))
                                    if k not in kwargs} | kwargs)


def _random_context(rng: random.Random) -> Dict[str, str]:
    return {
        'var': rng.choice(_VARS),
        'col': rng.choice(_COLUMNS),
        'table': rng.choice(_TABLES),
        'stype': rng.choice(_SET_TYPES),
        'conn': rng.choice(_CONN_VARS),
        'stmt': rng.choice(_STMT_VARS),
        'rs': rng.choice(_RS_VARS),
    }


def _build_safe_sink(rng: random.Random, index: int, context: Dict[str, str]) -> str:
    sink_tpl = _SAFE_SINKS[index % len(_SAFE_SINKS)]
    return _fill(sink_tpl, **context)


def _build_vuln_sink(rng: random.Random, index: int, context: Dict[str, str]) -> str:
    sink_tpl = _VULN_SINKS[index % len(_VULN_SINKS)]
    return _fill(sink_tpl, **context)


def _sink_index_for_family(
    rng: random.Random,
    family_map: Dict[str, List[int]],
    family_schedule: List[str],
    position: int,
) -> int:
    family = family_schedule[position % len(family_schedule)]
    return rng.choice(family_map[family])


def _noise_prefix(rng: random.Random, var: str) -> str:
    blocks = []
    if rng.random() < 0.22:
        blocks.append(_fill(rng.choice(_NOISE_BLOCKS), var=var))
    if rng.random() < 0.08:
        blocks.append(_fill(rng.choice(_NOISE_BLOCKS), var=var))
    return ' '.join(blocks)


def _mixed_snippet(rng: random.Random, index: int, pattern: tuple[str, ...]) -> Dict[str, Any]:
    source_tpl = _DATA_SOURCES[index % len(_DATA_SOURCES)]
    context = _random_context(rng)
    source = _fill(source_tpl, var=context['var'], col=context['col'], table=context['table'])
    source = f'{_noise_prefix(rng, context["var"])} {source}'.strip()

    sink_blocks = []
    for offset, sink_kind in enumerate(pattern):
        sink_context = dict(context)
        sink_context['col'] = rng.choice(_COLUMNS)
        sink_context['table'] = rng.choice(_TABLES)
        sink_context['conn'] = f"{context['conn']}{offset}"
        sink_context['stmt'] = f"{context['stmt']}{offset}"
        sink_context['rs'] = f"{context['rs']}{offset}"
        if sink_kind == 'S':
            safe_idx = _sink_index_for_family(
                rng, _SAFE_FAMILIES, _SAFE_FAMILY_SCHEDULE, index + offset
            )
            sink_body = _fill(_SAFE_SINKS[safe_idx], **sink_context)
            stmt_type = 'PreparedStatement'
        else:
            vuln_idx = _sink_index_for_family(
                rng, _VULN_FAMILIES, _VULN_FAMILY_SCHEDULE, index + offset
            )
            sink_body = _fill(_VULN_SINKS[vuln_idx], **sink_context)
            stmt_type = 'Statement'
        sink_blocks.append(_SINK_WRAPPER.format(
            conn=sink_context['conn'],
            stmt=sink_context['stmt'],
            rs=sink_context['rs'],
            stmt_type=stmt_type,
            sink=f'{_noise_prefix(rng, context["var"])} {sink_body}'.strip(),
        ))

    label = int(any(kind == 'V' for kind in pattern))

    snippet = f'String {context["var"]} = null; {source} {" ".join(sink_blocks)}'
    return {'code_snippet': snippet, 'is_vulnerable': label}


def _targeted_safe_then_vuln_snippet(rng: random.Random, index: int) -> Dict[str, Any]:
    """Generate a mixed method close to the manual mixedQueryFlow case."""
    context = _random_context(rng)
    source_tpl = _DATA_SOURCES[index % len(_DATA_SOURCES)]
    source = _fill(source_tpl, var=context['var'], col=context['col'], table=context['table'])

    safe_context = dict(context)
    safe_context['conn'] = f"{context['conn']}Safe"
    safe_context['stmt'] = f"{context['stmt']}Safe"
    safe_context['rs'] = f"{context['rs']}Safe"
    safe_idx = rng.choice([0, 3, 7, 10])
    safe_sink = _fill(_SAFE_SINKS[safe_idx], **safe_context)

    vuln_context = dict(context)
    vuln_context['conn'] = f"{context['conn']}Vuln"
    vuln_context['stmt'] = f"{context['stmt']}Vuln"
    vuln_context['rs'] = f"{context['rs']}Vuln"
    vuln_idx = rng.choice([10, 11, 12, 13])
    vuln_sink = _fill(_VULN_SINKS[vuln_idx], **vuln_context)

    snippet = (
        f'String {context["var"]} = null; {source} '
        + _SINK_WRAPPER.format(
            conn=safe_context['conn'],
            stmt=safe_context['stmt'],
            rs=safe_context['rs'],
            stmt_type='PreparedStatement',
            sink=safe_sink,
        )
        + ' '
        + _SINK_WRAPPER.format(
            conn=vuln_context['conn'],
            stmt=vuln_context['stmt'],
            rs=vuln_context['rs'],
            stmt_type='Statement',
            sink=vuln_sink,
        )
    )
    return {'code_snippet': snippet, 'is_vulnerable': 1}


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
    rng = random.Random(seed)
    rows: List[Dict[str, Any]] = []

    for i in range(n_safe):
        source_tpl = _DATA_SOURCES[i % len(_DATA_SOURCES)]
        sink_idx = _sink_index_for_family(rng, _SAFE_FAMILIES, _SAFE_FAMILY_SCHEDULE, i)
        sink_tpl = _SAFE_SINKS[sink_idx]

        var = rng.choice(_VARS)
        col = rng.choice(_COLUMNS)
        table = rng.choice(_TABLES)
        stype = rng.choice(_SET_TYPES)
        conn = rng.choice(_CONN_VARS)
        stmt = rng.choice(_STMT_VARS)
        rs = rng.choice(_RS_VARS)

        source = _fill(source_tpl, var=var, col=col, table=table)
        sink = _fill(sink_tpl, var=var, col=col, table=table, stype=stype,
                     conn=conn, stmt=stmt, rs=rs)
        snippet = _WRAPPER.format(
            var=var, conn=conn, stmt=stmt, rs=rs,
            stmt_type='PreparedStatement',
            source=f'{_noise_prefix(rng, var)} {source}'.strip(),
            sink=f'{_noise_prefix(rng, var)} {sink}'.strip(),
        )
        rows.append({'code_snippet': snippet, 'is_vulnerable': 0})

        # Add all-safe multi-sink methods at a controlled low rate.
        if i % 12 == 0:
            safe_pattern = ('S', 'S') if i % 24 else ('S', 'S', 'S')
            rows.append(_mixed_snippet(rng, i, safe_pattern))

    for i in range(n_vuln):
        # Mixed methods are important, but should stay a minority of vulnerable samples.
        if i % 16 == 0:
            rows.append(_targeted_safe_then_vuln_snippet(rng, i))
            continue
        if i % 8 == 0:
            pattern = _MIXED_FAMILY_SCHEDULE[(i // 8) % len(_MIXED_FAMILY_SCHEDULE)]
            rows.append(_mixed_snippet(rng, i, pattern))
            continue

        source_tpl = _DATA_SOURCES[i % len(_DATA_SOURCES)]
        sink_idx = _sink_index_for_family(rng, _VULN_FAMILIES, _VULN_FAMILY_SCHEDULE, i)
        sink_tpl = _VULN_SINKS[sink_idx]

        var = rng.choice(_VARS)
        col = rng.choice(_COLUMNS)
        table = rng.choice(_TABLES)
        conn = rng.choice(_CONN_VARS)
        stmt = rng.choice(_STMT_VARS)
        rs = rng.choice(_RS_VARS)

        source = _fill(source_tpl, var=var, col=col, table=table)
        sink = _fill(sink_tpl, var=var, col=col, table=table,
                     conn=conn, stmt=stmt, rs=rs)
        snippet = _WRAPPER.format(
            var=var, conn=conn, stmt=stmt, rs=rs,
            stmt_type='Statement',
            source=f'{_noise_prefix(rng, var)} {source}'.strip(),
            sink=f'{_noise_prefix(rng, var)} {sink}'.strip(),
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
