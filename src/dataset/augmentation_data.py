"""Store static data for augmentation."""

TABLES = [
    'users', 'accounts', 'orders', 'products', 'sessions', 'comments',
    'messages', 'roles', 'categories', 'transactions', 'profiles', 'tokens',
]

COLUMNS = [
    'id', 'username', 'email', 'slug', 'status', 'token', 'role', 'code',
    'category', 'reference', 'name', 'customer_id', 'owner', 'product_code',
]

VALUE_VARS = [
    'inputValue', 'rawValue', 'searchTerm', 'lookupKey', 'username', 'email',
    'slug', 'roleName', 'filterValue', 'customerRef', 'sessionToken',
]

SQL_VARS = ['sql', 'query', 'baseSql', 'finalSql', 'unsafeSql', 'lookupSql']
CONN_VARS = ['conn', 'connection', 'db', 'database']
STMT_VARS = ['stmt', 'statement', 'sqlStatement']
PREP_VARS = ['ps', 'pstmt', 'preparedStatement']
RS_VARS = ['rs', 'resultSet', 'results']
ALIAS_VARS = ['aliasSql', 'derivedSql', 'candidateSql', 'finalQuery']
TEMP_VARS = ['normalized', 'trimmed', 'fallback', 'auditValue']

NOISE_BLOCKS = [
    'int retries = 0; while (retries < 1) {{ retries++; }}',
    'boolean auditEnabled = true; if (auditEnabled) {{ audit("sql-flow"); }}',
    'String auditTrail = "trace-" + System.currentTimeMillis();',
    'if ({value_var} != null && {value_var}.length() > 64) {{ log({value_var}); }}',
    'for (int sampleIndex = 0; sampleIndex < 1; sampleIndex++) {{ touch(sampleIndex); }}',
]

SOURCE_BLOCKS = [
    'String {value_var} = request.getParameter("{column}");',
    'String {value_var} = System.getenv("{env_key}");',
    'String {value_var} = payload.get("{column}");',
    'String {value_var} = headers.get("{column}");',
    'String {value_var} = values[index];',
    'String {value_var} = scanner.nextLine();',
    'String {value_var} = incoming.{column};',
]

SAFE_LITERAL_SQL = [
    'select id from {table} where {column} = ?',
    'delete from {table} where {column} = ?',
    'select count(*) from {table} where {column} = ?',
    'update {table} set status = ? where {column} = ?',
    'insert into {table} ({column}) values (?)',
]

STATIC_EXEC_SQL = [
    'select count(*) from {table}',
    'select id from {table} where active = 1',
    'delete from {table} where archived = 1',
]
