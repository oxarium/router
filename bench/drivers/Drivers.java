import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

public class Drivers {
    static String one(HikariDataSource ds) {
        try (Connection c = ds.getConnection(); Statement s = c.createStatement()) {
            s.execute("SELECT 1");
            return "ok";
        } catch (Exception e) {
            return "error: " + e.getClass().getSimpleName() + " " + e.getMessage().replace('\n', ' ');
        }
    }

    public static void main(String[] args) throws Exception {
        String url = System.getenv("JDBC_URL"), user = System.getenv("PGUSER"), pw = System.getenv("PGPASSWORD");
        for (long wait : new long[] {100, 1000}) {
            HikariConfig cfg = new HikariConfig();
            cfg.setJdbcUrl(url);
            cfg.setUsername(user);
            cfg.setPassword(pw);
            cfg.setMaximumPoolSize(1);
            cfg.setMinimumIdle(1);
            try (HikariDataSource ds = new HikariDataSource(cfg)) {
                int pid;
                try (Connection c = ds.getConnection(); Statement s = c.createStatement();
                        ResultSet r = s.executeQuery("SELECT pg_backend_pid()")) {
                    r.next();
                    pid = r.getInt(1);
                }
                try (Connection a = DriverManager.getConnection(url, user, pw); Statement s = a.createStatement()) {
                    s.execute("SELECT pg_terminate_backend(" + pid + ")");
                }
                Thread.sleep(wait);
                String first = one(ds), second = one(ds);
                System.out.println("pgjdbc+HikariCP wait=" + wait + " first=" + first + " second=" + second);
            }
        }
    }
}
