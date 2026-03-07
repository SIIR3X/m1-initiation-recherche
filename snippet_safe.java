public void getUserById(Connection conn, String userId) throws SQLException {
    PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
    pstmt.setString(1, userId);
    ResultSet rs = pstmt.executeQuery();
}