import java.sql.*;

public class TestCase {

    // CAS 1 : variable intermédiaire (cas difficile)
    public void getUserById(Connection conn, String userId) throws SQLException {
        String query = "SELECT * FROM users WHERE id='" + userId + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(query);
    }

    // CAS 2 : concaténation directe dans executeQuery
    public void getUserByName(Connection conn, String name) throws SQLException {
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name='" + name + "'");
    }

    // CAS 3 : PreparedStatement sûr
    public void getUserSafe(Connection conn, String userId) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id=?");
        ps.setString(1, userId);
        ResultSet rs = ps.executeQuery();
    }

    // CAS 4 : variable intermédiaire avec INSERT
    public void insertUser(Connection conn, String username, String email) throws SQLException {
        String query = "INSERT INTO users (name, email) VALUES ('" + username + "', '" + email + "')";
        Statement stmt = conn.createStatement();
        stmt.executeUpdate(query);
    }

    // CAS 5 : PreparedStatement sûr avec INSERT
    public void insertUserSafe(Connection conn, String username, String email) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("INSERT INTO users (name, email) VALUES (?, ?)");
        ps.setString(1, username);
        ps.setString(2, email);
        ps.executeUpdate();
    }
}