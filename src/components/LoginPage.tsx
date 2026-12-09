import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Input, Label } from 'react-native-paper';

// Simple HTML-styled login form for the web app
export function LoginPage({ onLogin, onSignup }: { onLogin: (username: string, password: string) => void; onSignup?: () => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('ChangeMe123!');
  const [loggingIn, setLoggingIn] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    // If already logged in (token exists), redirect to dashboard
    const stored = localStorage.getItem('sentinelwatch_access_token');
    if (stored) {
      navigate('/dashboard');
    }
  }, [navigate]);

  const handleLogin = () => {
    setError(null);
    setLoggingIn(true);
    // Call the auth login function from api.ts
    import('../services/api').then(({ login }) => {
      login(username, password)
        .then(() => {
          navigate('/dashboard');
        })
        .catch((e: any) => {
          setError(`Login failed: ${e.message}`);
        })
        .finally(() => setLoggingIn(false));
    });
  };

  return (
    <div className="min-h-screen bg-bg p-8 flex flex-col items-center justify-center">
      {error && <div className="bg-red-100 text-red-800 p-4 rounded mb-4 animate-shake">{error}</div>}
      
      <div className="bg-surface p-8 rounded-xl shadow-xl max-w-md w-full">
        <h2 className="text-2xl font-bold text-center text-gray-800 mb-6">SentinelWatch Login</h2>
        
        <div className="space-y-4">
          <Label htmlFor="username">Username</Label>
          <Input
            id="username"
            value={username}
            onValueChange={setUsername}
            placeholder="admin"
            className="w-full"
          />
          
          <Label htmlFor="password">Password</Label>
          <Input
            id="password"
            type="password"
            value={password}
            onValueChange={setPassword}
            placeholder="ChangeMe123!"
            className="w-full"
          />
        </div>
        
        <div className="flex justify-end space-x-2">
          <button
            onClick={handleLogin}
            disabled={loggingIn}
            className="bg-blue-600 text-white px-4 py-2 rounded hover:bg-blue-700 transition-colors text-sm font-medium"
          >
            {loggingIn ? 'Logging in...' : 'Sign In'}
          </button>
        </div>
      </div>
      
      <div className="mt-6 text-center text-sm text-gray-600">
        <p>Don't have an account?</p>
        <button onClick={() => window.location.href='/signup'}" className="text-blue-600 hover underline cursor-pointer">Sign up</button>
      </div>
    </div>
  );
}