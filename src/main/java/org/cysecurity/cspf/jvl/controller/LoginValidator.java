package org.cysecurity.cspf.jvl.controller;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import javax.servlet.ServletException;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import org.cysecurity.cspf.jvl.model.DBConnect;

public class LoginValidator extends HttpServlet {

    private static final long serialVersionUID = 1L;

    protected void processRequest(HttpServletRequest request,
            HttpServletResponse response) throws ServletException, IOException {

        String user = request.getParameter("username").trim();
        String pass = request.getParameter("password").trim();
        try {
            Connection con = new DBConnect().connect(
                getServletContext().getRealPath("/WEB-INF/config.properties"));

            if(con != null && !con.isClosed()) {
                // prepared statement — fixes SQLi
                PreparedStatement ps = con.prepareStatement(
                    "SELECT * FROM users WHERE username = ? AND password = ?"
                );
                ps.setString(1, user);
                ps.setString(2, pass);
                ResultSet rs = ps.executeQuery();

                if(rs != null && rs.next()) {
                    HttpSession session = request.getSession();
                    session.setAttribute("isLoggedIn", "1");
                    session.setAttribute("userid", rs.getString("id"));
                    session.setAttribute("user", rs.getString("username"));
                    session.setAttribute("avatar", rs.getString("avatar"));

                    // cookie fix — add HttpOnly and Secure flags
                    Cookie privilege = new Cookie("privilege", "user");
                    privilege.setHttpOnly(true);
                    privilege.setSecure(true);
                    response.addCookie(privilege);

                    if(request.getParameter("RememberMe") != null) {
                        Cookie usernameCookie = new Cookie("username", user);
                        usernameCookie.setHttpOnly(true);
                        usernameCookie.setSecure(true);
                        response.addCookie(usernameCookie);
                        // password cookie removed — never store credentials in cookies
                    }
                    response.sendRedirect(
                        response.encodeURL("ForwardMe?location=/index.jsp"));
                } else {
                    response.sendRedirect(
                        "ForwardMe?location=/login.jsp&err=Invalid Username or Password");
                }
            }
        } catch(Exception ex) {
            response.sendRedirect("login.jsp?err=something went wrong");
        }
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        processRequest(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        processRequest(request, response);
    }

    @Override
    public String getServletInfo() {
        return "Short description";
    }
}