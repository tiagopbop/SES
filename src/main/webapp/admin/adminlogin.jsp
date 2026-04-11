<%@page import="org.cysecurity.cspf.jvl.model.HashMe"%>
<%@page import="java.sql.PreparedStatement"%>
<%@page import="java.sql.Statement"%>
<%@page import="java.sql.ResultSet"%>
<%@page import="java.sql.SQLException"%>
<%@page import="org.cysecurity.cspf.jvl.model.DBConnect"%>
<%@page import="java.sql.Connection"%>
<%@page import="org.apache.commons.text.StringEscapeUtils"%>
<%
if(request.getParameter("Login") != null)
{
    Connection con = new DBConnect().connect(getServletContext().getRealPath("/WEB-INF/config.properties"));
    String user = request.getParameter("username");
    String pass = request.getParameter("password");
    try
    {
        if(con != null && !con.isClosed())
        {
            // prepared statement — fixes SQLi
            PreparedStatement ps = con.prepareStatement(
                "SELECT * FROM users WHERE username = ? AND password = ? AND privilege = 'admin'"
            );
            ps.setString(1, user);
            ps.setString(2, pass);
            ResultSet rs = ps.executeQuery();

            if(rs != null && rs.next()) {
                session.setAttribute("isLoggedIn", "1");
                session.setAttribute("userid", rs.getString("id"));
                session.setAttribute("user", rs.getString("username"));
                session.setAttribute("avatar", rs.getString("avatar"));
                session.setAttribute("privilege", rs.getString("privilege"));

                // cookie fix — add HttpOnly and Secure flags
                Cookie privilege = new Cookie("privilege", "admin");
                privilege.setPath(request.getContextPath());
                privilege.setHttpOnly(true);
                privilege.setSecure(true);
                response.addCookie(privilege);

                response.sendRedirect("admin.jsp");
            } else {
                response.sendRedirect("adminlogin.jsp?err=Username/Password is wrong");
            }
        }
    }
    catch(SQLException ex)
    {
        response.sendRedirect("adminlogin.jsp?err=Something went wrong");
    }
    catch(Exception e)
    {
        // don't expose exception details in the URL
        response.sendRedirect("adminlogin.jsp?err=Something went wrong");
    }
}
%>
<%@ include file="/header.jsp" %>
<b>Admin Login Page:</b><br/>
<form action="adminlogin.jsp" method="post">
<table> 
    <tr><td>UserName: </td><td><input type="text" name="username" /></td></tr>
    <tr><td>Password :</td><td><input type="password" name="password"/></td></tr>
    <tr><td><input type="submit" name="Login" value="Login"/></td></tr>
    <tr><td></td><td class="fail">
        <%
        // escape err param — fixes reflected XSS
        if(request.getParameter("err") != null) {
            out.print(StringEscapeUtils.escapeHtml4(request.getParameter("err")));
        }
        %>
    </td></tr>
</table>  
</form>
<%@ include file="/footer.jsp" %>