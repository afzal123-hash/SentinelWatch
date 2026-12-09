import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { useState, useEffect } from 'react';
import { useAuth } from '../hooks/useAuth';

/** Renders the protected route if the user is authenticated.
 *  If not authenticated, redirects to /login, passing the original
 *  location as a query parameter so we can redirect back after login.
 */
export default function ProtectedRoute() {
  const { username, role, loggedIn, login, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    if (!loggedIn) {
      // Store the attempted path so we can redirect after login
      const searchParams = new URLSearchParams();
      searchParams.set('redirect', location.pathname + location.search);
      navigate(`/login?${searchParams.toString()}`);
    }
  }, [loggedIn, location, navigate]);

  if (!loggedIn) return null; // redirect effect will handle it

  return null; // Route is protected, render children
}