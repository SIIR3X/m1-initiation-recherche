import java.sql.*;

/**
 * Sample Java file for SQL injection vulnerability testing.
 * Contains both safe (parameterized) and vulnerable (string concatenation) functions.
 */
public class TestFunctions {

    // -------------------------------------------------------------------------
    // SAFE functions — use PreparedStatement with placeholders
    // -------------------------------------------------------------------------

    // @safe
    public User getUserById(Connection conn, int userId) throws SQLException {
        String query = "SELECT id, username, email FROM users WHERE id = ?";
        PreparedStatement stmt = conn.prepareStatement(query);
        stmt.setInt(1, userId);
        ResultSet rs = stmt.executeQuery();
        if (rs.next()) {
            return new User(rs.getInt("id"), rs.getString("username"), rs.getString("email"));
        }
        return null;
    }

    // @safe
    public boolean updateUserEmail(Connection conn, int userId, String newEmail) throws SQLException {
        String query = "UPDATE users SET email = ? WHERE id = ?";
        PreparedStatement stmt = conn.prepareStatement(query);
        stmt.setString(1, newEmail);
        stmt.setInt(2, userId);
        int rows = stmt.executeUpdate();
        return rows > 0;
    }

    // @safe
    public void deleteUserById(Connection conn, int userId) throws SQLException {
        String query = "DELETE FROM users WHERE id = ?";
        PreparedStatement stmt = conn.prepareStatement(query);
        stmt.setInt(1, userId);
        stmt.executeUpdate();
    }

    // @safe
    public List<Product> searchProductsByCategory(Connection conn, String category) throws SQLException {
        String query = "SELECT id, name, price FROM products WHERE category = ? ORDER BY name";
        PreparedStatement stmt = conn.prepareStatement(query);
        stmt.setString(1, category);
        ResultSet rs = stmt.executeQuery();
        List<Product> results = new ArrayList<>();
        while (rs.next()) {
            results.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price")));
        }
        return results;
    }

    // -------------------------------------------------------------------------
    // VULNERABLE functions — build query by string concatenation with user input
    // -------------------------------------------------------------------------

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

    // -------------------------------------------------------------------------
    // Additional varied cases — more noise, more styles, multiple sinks
    // -------------------------------------------------------------------------

    // @safe
    public List<Order> findOrdersByStatusAndLimit(Connection conn, String status, int limit) throws SQLException {
        String normalizedStatus = status == null ? "PENDING" : status.trim().toUpperCase();
        int effectiveLimit = Math.max(1, Math.min(limit, 100));
        String sql = "SELECT id, total, created_at FROM orders WHERE status = ? ORDER BY created_at DESC";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setString(1, normalizedStatus);
        ResultSet rs = stmt.executeQuery();

        List<Order> orders = new ArrayList<>();
        int count = 0;
        while (rs.next() && count < effectiveLimit) {
            orders.add(new Order(rs.getInt("id"), rs.getDouble("total"), rs.getTimestamp("created_at")));
            count++;
        }
        return orders;
    }

    // @safe
    public boolean archiveUser(Connection conn, int userId, String archivedBy) throws SQLException {
        String actor = archivedBy == null ? "system" : archivedBy.trim();
        String sql = "UPDATE users SET archived = ?, archived_by = ? WHERE id = ?";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setBoolean(1, true);
        stmt.setString(2, actor);
        stmt.setInt(3, userId);
        return stmt.executeUpdate() > 0;
    }

    // @safe
    public void insertAuditLog(Connection conn, String action, String actor, String details) throws SQLException {
        String cleanedAction = action == null ? "UNKNOWN" : action.trim();
        String cleanedActor = actor == null ? "anonymous" : actor.trim();
        String payload = details == null ? "" : details.trim();

        String sql = "INSERT INTO audit_logs(action, actor, details) VALUES (?, ?, ?)";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setString(1, cleanedAction);
        stmt.setString(2, cleanedActor);
        stmt.setString(3, payload);
        stmt.executeUpdate();
    }

    // @safe
    public List<Product> searchProductsWithOptionalPrice(Connection conn, String category, double minPrice) throws SQLException {
        String sql = "SELECT id, name, price FROM products WHERE category = ? AND price >= ? ORDER BY price DESC";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setString(1, category == null ? "misc" : category.trim());
        stmt.setDouble(2, minPrice);
        ResultSet rs = stmt.executeQuery();

        List<Product> products = new ArrayList<>();
        while (rs.next()) {
            products.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getDouble("price")));
        }
        return products;
    }

    // @safe
    public User loadUserWithRetry(Connection conn, String username) throws SQLException {
        String safeUsername = username == null ? "" : username.trim();
        SQLException lastError = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                String sql = "SELECT id, username, email FROM users WHERE username = ?";
                PreparedStatement stmt = conn.prepareStatement(sql);
                stmt.setString(1, safeUsername);
                ResultSet rs = stmt.executeQuery();
                if (rs.next()) {
                    return new User(rs.getInt("id"), rs.getString("username"), rs.getString("email"));
                }
                return null;
            } catch (SQLException ex) {
                lastError = ex;
            }
        }
        throw lastError;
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

    // -------------------------------------------------------------------------
    // Robustness cases — edge cases and harder variants
    // -------------------------------------------------------------------------

    // @safe
    public List<User> searchUsersByEmailDomain(Connection conn, String domain) throws SQLException {
        String normalizedDomain = domain == null ? "example.com" : domain.trim().toLowerCase();
        String sql = "SELECT id, username, email FROM users WHERE email LIKE ? ORDER BY username";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setString(1, "%" + normalizedDomain);
        ResultSet rs = stmt.executeQuery();
        List<User> results = new ArrayList<>();
        while (rs.next()) {
            results.add(new User(rs.getInt("id"), rs.getString("username"), rs.getString("email")));
        }
        return results;
    }

    // @safe
    public boolean removeExpiredSession(Connection conn, String sessionToken) throws SQLException {
        String sql = "DELETE FROM sessions WHERE token = ?";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setString(1, sessionToken == null ? "" : sessionToken.trim());
        return stmt.executeUpdate() > 0;
    }

    // @safe
    public int updateProductStock(Connection conn, int productId, int stock) throws SQLException {
        int normalizedStock = Math.max(0, stock);
        String sql = "UPDATE products SET stock = ? WHERE id = ?";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setInt(1, normalizedStock);
        stmt.setInt(2, productId);
        return stmt.executeUpdate();
    }

    // @safe
    public List<String> exportActiveUsernames(Connection conn) throws SQLException {
        String sql = "
        SELECT username FROM users WHERE archived = ? ORDER BY username
        ";
        
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setBoolean(1, false);
        ResultSet rs = stmt.executeQuery();
        List<String> usernames = new ArrayList<>();
        while (rs.next()) {
            usernames.add(rs.getString("username"));
        }
        return usernames;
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
}
