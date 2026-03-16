public class Model1Output {

    /*
    Function: vulnerableLookup
    Vulnerable: 97.6%
    Safe: 2.4%
    Verdict: VULNERABLE
    */
    public boolean vulnerableLookup(java.sql.Connection conn, String username) throws java.sql.SQLException {
            String sql = "SELECT id FROM users WHERE username = '" + username + "'";
            java.sql.Statement stmt = conn.createStatement();
            return stmt.execute(sql);
        }

}
