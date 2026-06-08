public class Model1Input {

    public boolean safeLookup(java.sql.Connection conn, int userId) throws java.sql.SQLException {
        String sql = "SELECT id FROM users WHERE id = ?";
        java.sql.PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setInt(1, userId);
        return stmt.executeQuery().next();
    }

    public boolean vulnerableLookup(java.sql.Connection conn, String username) throws java.sql.SQLException {
        String sql = "SELECT id FROM users WHERE username = '" + username + "'";
        java.sql.Statement stmt = conn.createStatement();
        return stmt.execute(sql);
    }
}
