SQL_DETECTION_PATTERNS = [
    r'\.execute\s*\(',
    r'\.executeQuery\s*\(',
    r'\.executeUpdate\s*\(',
    r'\.executeBatch\s*\(',
    r'\.addBatch\s*\(',
    r'\.prepareStatement\s*\(',
    r'\.createStatement\s*\(',
    r'Connection\s+\w+\s*=',
    r'Statement\s+\w+\s*=',
    r'PreparedStatement\s+\w+\s*=',
]

SQL_EXEC_PATTERNS = [
    r'\.execute\s*\(',
    r'\.executeQuery\s*\(',
    r'\.executeUpdate\s*\(',
    r'\.executeBatch\s*\(',
    r'\.addBatch\s*\(',
    r'\.prepareStatement\s*\(',
]

FIX_SUGGESTIONS = {
    'statement_concatenation': (
        "Utiliser PreparedStatement avec des paramètres (?) et setString() au lieu de concaténation. "
        "Exemple : PreparedStatement pstmt = conn.prepareStatement(\"SELECT * FROM users WHERE id=?\"); "
        "pstmt.setString(1, userId);"
    ),
    'preparedstatement_concatenation': (
        "Ne pas concaténer de variables dans prepareStatement(). "
        "Utiliser des placeholders (?) et les méthodes setString/setInt. "
        "Exemple : prepareStatement(\"... WHERE name=?\") au lieu de prepareStatement(\"... WHERE name='\" + var + \"'\")"
    )
}

CSV_FIELDNAMES = ['code_snippet', 'is_vulnerable', 'vulnerable_line', 'fix_suggestion']
