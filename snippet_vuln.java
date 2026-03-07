public void getUserById(Connection conn, String userId) throws SQLException {
    Statement stmt = conn.createStatement();
    ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id='" + userId + "'");
}