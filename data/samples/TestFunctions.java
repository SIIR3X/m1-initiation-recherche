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
}
