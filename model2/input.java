import java.sql.*;
import java.util.*;

/**
 * Sample Java file for line localization testing.
 * Contains only vulnerable local SQL injection methods.
 */
public class TestFunctions {

    // @vulnerable
    public User loginUser(Connection conn, String username, String password) throws SQLException {
        String query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(query);
        if (rs.next()) {
            return new User(rs.getInt("id"), rs.getString("username"), rs.getString("email"));
        }
        return null;
    }

    // @vulnerable
    public List<User> searchUsersByName(Connection conn, String name) throws SQLException {
        String query = "SELECT id, username FROM users WHERE username LIKE '%" + name + "%'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(query);
        List<User> results = new ArrayList<>();
        while (rs.next()) {
            results.add(new User(rs.getInt("id"), rs.getString("username"), null));
        }
        return results;
    }

    // @vulnerable
    public void deleteUserByUsername(Connection conn, String username) throws SQLException {
        String query = "DELETE FROM users WHERE username = '" + username + "'";
        Statement stmt = conn.createStatement();
        stmt.executeUpdate(query);
    }

    // @vulnerable
    public Product getProductByName(Connection conn, String productName) throws SQLException {
        String sql = "SELECT id, name, price FROM products WHERE name = '" + productName + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        if (rs.next()) {
            return new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price"));
        }
        return null;
    }

    // @vulnerable
    public List<Product> searchProductsWithBuilder(Connection conn, String keyword) throws SQLException {
        String trimmedKeyword = keyword == null ? "" : keyword.trim();
        StringBuilder sql = new StringBuilder("SELECT id, name, price FROM products WHERE name LIKE '%");
        sql.append(trimmedKeyword);
        sql.append("%' ORDER BY name");

        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql.toString());
        List<Product> results = new ArrayList<>();
        while (rs.next()) {
            results.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price")));
        }
        return results;
    }

    // @vulnerable
    public boolean deleteOrderByReference(Connection conn, String ref) throws SQLException {
        String effectiveRef = ref == null ? "" : ref.trim();
        String sql = String.format("DELETE FROM orders WHERE reference = '%s'", effectiveRef);
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(sql) > 0;
    }

    // @vulnerable
    public User loadUserFromRawFilter(Connection conn, String rawFilter) throws SQLException {
        String whereClause = rawFilter == null ? "1=1" : rawFilter.trim();
        String sql = "SELECT id, username, email FROM users WHERE " + whereClause;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        if (rs.next()) {
            return new User(rs.getInt("id"), rs.getString("username"), rs.getString("email"));
        }
        return null;
    }

    // @vulnerable
    public void batchRenameUsers(Connection conn, List<String> usernames) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String username : usernames) {
            String cleaned = username == null ? "" : username.trim();
            stmt.addBatch("UPDATE users SET last_seen = NOW() WHERE username = '" + cleaned + "'");
        }
        stmt.executeBatch();
    }

    // @vulnerable
    public boolean mixedQueryFlow(Connection conn, String email, String username) throws SQLException {
        String safeSql = "SELECT id FROM users WHERE email = ?";
        PreparedStatement safeStmt = conn.prepareStatement(safeSql);
        safeStmt.setString(1, email == null ? "" : email.trim());
        ResultSet safeRs = safeStmt.executeQuery();
        if (safeRs.next()) {
            return true;
        }

        String unsafeSql = "DELETE FROM users WHERE username = '" + username + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(unsafeSql) > 0;
    }

    // @vulnerable
    public List<Order> searchOrdersByCustomer(Connection conn, String customerName) throws SQLException {
        String sql = "SELECT id, total, created_at FROM orders WHERE customer_name LIKE '%" + customerName + "%'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<Order> orders = new ArrayList<>();
        while (rs.next()) {
            orders.add(new Order(rs.getInt("id"), rs.getDouble("total"), rs.getTimestamp("created_at")));
        }
        return orders;
    }

    // @vulnerable
    public boolean deleteCommentBySlug(Connection conn, String slug) throws SQLException {
        String query = "DELETE FROM comments WHERE slug = '" + slug + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(query) > 0;
    }

    // @vulnerable
    public Product findProductWithDynamicSqlVariable(Connection conn, String productCode) throws SQLException {
        String sql = "SELECT id, name, price FROM products WHERE code = '" + productCode + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        if (rs.next()) {
            return new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price"));
        }
        return null;
    }

    // @vulnerable
    public void batchDeleteSessions(Connection conn, List<String> tokens) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String token : tokens) {
            String sql = "DELETE FROM sessions WHERE token = '" + token + "'";
            stmt.addBatch(sql);
        }
        stmt.executeBatch();
    }

    // @vulnerable
    public boolean safeThenUnsafeLookup(Connection conn, String email, String slug) throws SQLException {
        String safeSql = "SELECT id FROM users WHERE email = ?";
        PreparedStatement safeStmt = conn.prepareStatement(safeSql);
        safeStmt.setString(1, email == null ? "" : email.trim());
        ResultSet rs = safeStmt.executeQuery();
        if (rs.next()) {
            return true;
        }

        String query = "DELETE FROM products WHERE slug = '" + slug + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(query) > 0;
    }

    // @vulnerable
    public List<User> searchUsersWithFormattedQuery(Connection conn, String role) throws SQLException {
        String query = String.format("SELECT id, username FROM users WHERE role = '%s'", role);
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(query);
        List<User> users = new ArrayList<>();
        while (rs.next()) {
            users.add(new User(rs.getInt("id"), rs.getString("username"), null));
        }
        return users;
    }

    // @vulnerable
    public User buildTwoQueriesButExecuteUnsafeOne(Connection conn, String username, int userId) throws SQLException {
        String safeSql = "SELECT id, username, email FROM users WHERE id = ?";
        String unsafeSql = "SELECT id, username, email FROM users WHERE username = '" + username + "'";
        PreparedStatement safeStmt = conn.prepareStatement(safeSql);
        safeStmt.setInt(1, userId);
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(unsafeSql);
        if (rs.next()) {
            return new User(rs.getInt("id"), rs.getString("username"), rs.getString("email"));
        }
        return null;
    }

    // @vulnerable
    public boolean mixedDeleteButExecuteUnsafeVariable(Connection conn, String slug, int id) throws SQLException {
        String safeDelete = "DELETE FROM comments WHERE id = ?";
        String unsafeDelete = "DELETE FROM comments WHERE slug = '" + slug + "'";
        PreparedStatement safeStmt = conn.prepareStatement(safeDelete);
        safeStmt.setInt(1, id);
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(unsafeDelete) > 0;
    }

    // @vulnerable
    public List<User> searchUsersWithMultilineConcatenatedSql(Connection conn, String role, String status) throws SQLException {
        String effectiveRole = role == null ? "" : role.trim();
        String effectiveStatus = status == null ? "" : status.trim();

        String sql =
            "SELECT id, username " +
            "FROM users " +
            "WHERE role = '" + effectiveRole + "' " +
            "AND status = '" + effectiveStatus + "'";

        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<User> users = new ArrayList<>();
        while (rs.next()) {
            users.add(new User(rs.getInt("id"), rs.getString("username"), null));
        }
        return users;
    }

    // @vulnerable
    public boolean prepareFromAliasChainThenExecute(Connection conn, String email) throws SQLException {
        String baseSql = "SELECT id FROM users WHERE email = '" + email + "'";
        String aliasSql = baseSql;
        String finalSql = aliasSql;

        PreparedStatement stmt = conn.prepareStatement(finalSql);
        return stmt.execute();
    }

    // @vulnerable
    public int[] batchDeleteWithMultilineAlias(Connection conn, List<String> slugs) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String slug : slugs) {
            String cleanedSlug = slug == null ? "" : slug.trim();
            String sql =
                "DELETE FROM comments " +
                "WHERE slug = '" + cleanedSlug + "'";
            String aliasSql = sql;
            stmt.addBatch(aliasSql);
        }
        return stmt.executeBatch();
    }

    // @vulnerable
    public boolean executeConditionalAlias(Connection conn, String tableName, String id) throws SQLException {
        String safeSql = "SELECT 1";
        String dangerousSql = "DELETE FROM " + tableName + " WHERE id = '" + id + "'";
        String chosenSql = dangerousSql == null ? safeSql : dangerousSql;

        Statement stmt = conn.createStatement();
        return stmt.execute(chosenSql);
    }

    // @vulnerable
    public List<Product> executeFormattedOrderByWithAlias(Connection conn, String column, String category) throws SQLException {
        String baseSql = "SELECT id, name, price FROM products WHERE category = ? ORDER BY ";
        String orderedSql = baseSql + column;
        String finalSql = orderedSql;

        PreparedStatement stmt = conn.prepareStatement(finalSql);
        stmt.setString(1, category == null ? "" : category.trim());

        ResultSet rs = stmt.executeQuery();
        List<Product> products = new ArrayList<>();
        while (rs.next()) {
            products.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price")));
        }
        return products;
    }

    // @vulnerable
    public boolean executeSqlBuiltAcrossHelperVariables(Connection conn, String status, String slug) throws SQLException {
        String firstFilter = "status = '" + status + "'";
        String secondFilter = firstFilter + " AND slug = '" + slug + "'";
        String sql = "UPDATE comments SET archived = 1 WHERE " + secondFilter;

        Statement stmt = conn.createStatement();
        return stmt.execute(sql);
    }

    // @vulnerable
    public List<User> searchUsersByRoleSuffixUnsafe(Connection conn, String suffix) throws SQLException {
        String sql = "SELECT id, username, email FROM users WHERE role LIKE '%" + suffix + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<User> users = new ArrayList<>();
        while (rs.next()) {
            users.add(new User(rs.getInt("id"), rs.getString("username"), rs.getString("email")));
        }
        return users;
    }

    // @vulnerable
    public boolean deleteInvoiceByExternalIdUnsafe(Connection conn, String externalId) throws SQLException {
        String sql = "DELETE FROM invoices WHERE external_id = '" + externalId + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(sql) > 0;
    }

    // @vulnerable
    public List<User> runArbitraryUserFilterUnsafe(Connection conn, String rawWhere) throws SQLException {
        String filter = rawWhere == null ? "1=1" : rawWhere.trim();
        String sql = "SELECT id, username, email FROM users WHERE " + filter;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<User> users = new ArrayList<>();
        while (rs.next()) {
            users.add(new User(rs.getInt("id"), rs.getString("username"), rs.getString("email")));
        }
        return users;
    }

    // @vulnerable
    public List<Product> executeSearchWithBuilderUnsafe(Connection conn, String queryText) throws SQLException {
        StringBuilder builder = new StringBuilder("SELECT id, name, price FROM products WHERE name LIKE '%");
        builder.append(queryText == null ? "" : queryText.trim());
        builder.append("%' ORDER BY id");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(builder.toString());

        List<Product> products = new ArrayList<>();
        while (rs.next()) {
            products.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price")));
        }
        return products;
    }

    // @vulnerable
    public int batchUpdateProfilesUnsafe(Connection conn, List<String> ids) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String id : ids) {
            String cleanedId = id == null ? "" : id.trim();
            String sql = "UPDATE profiles SET last_seen = NOW() WHERE external_id = '" + cleanedId + "'";
            stmt.addBatch(sql);
        }
        return stmt.executeBatch().length;
    }

    // @vulnerable
    public boolean executeFormattedDeleteUnsafe(Connection conn, String code) throws SQLException {
        String effectiveCode = code == null ? "" : code.trim();
        String sql = String.format("DELETE FROM exports WHERE code = '%s'", effectiveCode);
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(sql) > 0;
    }

    // @vulnerable
    public List<Product> searchProductsWithAliasSqlUnsafe(Connection conn, String tag) throws SQLException {
        String baseSql = "SELECT id, name, price FROM products WHERE tag = '" + tag + "'";
        String finalSql = baseSql;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(finalSql);
        List<Product> products = new ArrayList<>();
        while (rs.next()) {
            products.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price")));
        }
        return products;
    }

    // @vulnerable
    public List<Order> runPagedQueryWithDynamicOrderUnsafe(Connection conn, String orderBy, String state) throws SQLException {
        String normalizedState = state == null ? "OPEN" : state.trim();
        String sql = "SELECT id, total, created_at FROM orders WHERE status = '" + normalizedState + "' ORDER BY " + orderBy;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<Order> orders = new ArrayList<>();
        while (rs.next()) {
            orders.add(new Order(rs.getInt("id"), rs.getDouble("total"), rs.getTimestamp("created_at")));
        }
        return orders;
    }

    // @vulnerable
    public boolean executePreparedAliasDeleteUnsafe(Connection conn, String email) throws SQLException {
        String rawSql = "DELETE FROM users WHERE email = '" + email + "'";
        String aliasSql = rawSql;
        PreparedStatement stmt = conn.prepareStatement(aliasSql);
        return stmt.execute();
    }

    // @vulnerable
    public int deleteOrdersByLoopUnsafe(Connection conn, List<String> refs) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String ref : refs) {
            String cleanedRef = ref == null ? "" : ref.trim();
            stmt.addBatch("DELETE FROM orders WHERE reference = '" + cleanedRef + "'");
        }
        return stmt.executeBatch().length;
    }

    // @vulnerable
    public List<String> findSessionsWithRawPredicateUnsafe(Connection conn, String predicate) throws SQLException {
        String effectivePredicate = predicate == null ? "1=1" : predicate.trim();
        String sql = "SELECT token FROM sessions WHERE " + effectivePredicate;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<String> tokens = new ArrayList<>();
        while (rs.next()) {
            tokens.add(rs.getString("token"));
        }
        return tokens;
    }

    // @vulnerable
    public boolean executeSqlFromJoinedFragmentsUnsafe(Connection conn, String status, String owner) throws SQLException {
        String firstPart = "status = '" + status + "'";
        String secondPart = firstPart + " AND owner = '" + owner + "'";
        String sql = "UPDATE tasks SET archived = 1 WHERE " + secondPart;
        Statement stmt = conn.createStatement();
        return stmt.execute(sql);
    }

    // @vulnerable
    public List<String> searchLogsWithUnsafeTailUnsafe(Connection conn, String tail) throws SQLException {
        String head = "SELECT action FROM audit_logs WHERE actor = 'system'";
        String sql = head + " " + tail;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<String> logs = new ArrayList<>();
        while (rs.next()) {
            logs.add(rs.getString("action"));
        }
        return logs;
    }

    // @vulnerable
    public boolean executeConditionalDeleteUnsafe(Connection conn, String tableName, String slug) throws SQLException {
        String safeSql = "SELECT 1";
        String dangerousSql = "DELETE FROM " + tableName + " WHERE slug = '" + slug + "'";
        String sqlToRun = dangerousSql == null ? safeSql : dangerousSql;
        Statement stmt = conn.createStatement();
        return stmt.execute(sqlToRun);
    }

    // @vulnerable
    public int batchInsertAuditUnsafe(Connection conn, List<String> actors) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String actor : actors) {
            String cleanedActor = actor == null ? "" : actor.trim();
            String sql = "INSERT INTO audit_logs(actor, details) VALUES ('" + cleanedActor + "', 'generated')";
            stmt.addBatch(sql);
        }
        return stmt.executeBatch().length;
    }

    // @vulnerable
    public List<User> selectUsersWithUnsafeInClause(Connection conn, String idsClause) throws SQLException {
        String sql = "SELECT id, username, email FROM users WHERE id IN (" + idsClause + ")";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<User> users = new ArrayList<>();
        while (rs.next()) {
            users.add(new User(rs.getInt("id"), rs.getString("username"), rs.getString("email")));
        }
        return users;
    }

    // @vulnerable
    public int runUnsafeSummaryByColumn(Connection conn, String column) throws SQLException {
        String baseSql = "SELECT COUNT(*) FROM users GROUP BY ";
        String sql = baseSql + column;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        if (rs.next()) {
            return rs.getInt(1);
        }
        return 0;
    }

    // @vulnerable
    public List<User> searchUsersWithUnionUnsafe(Connection conn, String username) throws SQLException {
        String sql = "SELECT id, username, email FROM users WHERE username = '" + username + "' UNION SELECT id, username, email FROM admins";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<User> users = new ArrayList<>();
        while (rs.next()) {
            users.add(new User(rs.getInt("id"), rs.getString("username"), rs.getString("email")));
        }
        return users;
    }

    // @vulnerable
    public boolean deleteReportsByDynamicTableUnsafe(Connection conn, String tableName, String code) throws SQLException {
        String sql = "DELETE FROM " + tableName + " WHERE code = '" + code + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(sql) > 0;
    }

    // @vulnerable
    public boolean executePreparedStatusUpdateUnsafe(Connection conn, String status, String owner) throws SQLException {
        String baseSql = "UPDATE tasks SET status = '" + status + "' WHERE owner = '" + owner + "'";
        String aliasSql = baseSql;
        PreparedStatement stmt = conn.prepareStatement(aliasSql);
        return stmt.executeUpdate() > 0;
    }

    // @vulnerable
    public int batchDeleteUsersByDomainUnsafe(Connection conn, List<String> domains) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String domain : domains) {
            String cleanedDomain = domain == null ? "" : domain.trim();
            String sql = "DELETE FROM users WHERE email LIKE '%@" + cleanedDomain + "'";
            String aliasSql = sql;
            stmt.addBatch(aliasSql);
        }
        return stmt.executeBatch().length;
    }

    // @vulnerable
    public List<String> searchMessagesWithFormatAliasUnsafe(Connection conn, String channel, String body) throws SQLException {
        String baseSql = String.format("SELECT content FROM messages WHERE channel = '%s'", channel);
        String sql = baseSql + " AND content LIKE '%" + body + "%'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<String> messages = new ArrayList<>();
        while (rs.next()) {
            messages.add(rs.getString("content"));
        }
        return messages;
    }

    // @vulnerable
    public boolean executeBuilderDeleteByOwnerUnsafe(Connection conn, String owner) throws SQLException {
        StringBuilder builder = new StringBuilder("DELETE FROM tasks WHERE owner = '");
        builder.append(owner);
        builder.append("'");
        Statement stmt = conn.createStatement();
        return stmt.executeUpdate(builder.toString()) > 0;
    }

    // @vulnerable
    public boolean runUnsafeStatusPredicateAlias(Connection conn, String predicate) throws SQLException {
        String tail = predicate == null ? "1=1" : predicate.trim();
        String querySql = "SELECT id FROM users WHERE " + tail;
        String finalSql = querySql;
        Statement stmt = conn.createStatement();
        return stmt.execute(finalSql);
    }

    // @vulnerable
    public List<Order> searchOrdersWithUnsafeWindowUnsafe(Connection conn, String startDate, String endDate) throws SQLException {
        String sql = "SELECT id, total, created_at FROM orders WHERE created_at >= '" + startDate + "' AND created_at <= '" + endDate + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<Order> orders = new ArrayList<>();
        while (rs.next()) {
            orders.add(new Order(rs.getInt("id"), rs.getDouble("total"), rs.getTimestamp("created_at")));
        }
        return orders;
    }

    // @vulnerable
    public boolean executeUnsafePreparedDeleteAliasChain(Connection conn, String slug) throws SQLException {
        String firstSql = "DELETE FROM comments WHERE slug = '" + slug + "'";
        String secondSql = firstSql;
        String thirdSql = secondSql;
        PreparedStatement stmt = conn.prepareStatement(thirdSql);
        return stmt.execute();
    }

    // @vulnerable
    public int batchInsertExportsUnsafe(Connection conn, List<String> codes) throws SQLException {
        Statement stmt = conn.createStatement();
        for (String code : codes) {
            String cleanedCode = code == null ? "" : code.trim();
            String sql = String.format("INSERT INTO exports(code, status) VALUES ('%s', 'NEW')", cleanedCode);
            stmt.addBatch(sql);
        }
        return stmt.executeBatch().length;
    }
}
