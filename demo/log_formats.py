"""Alternate logging formats for two controlled experiments on the demo service."""

FORMATS = {
    'development': {
        'Normal request completed': 'Public resource served',
        'Resource not found': 'Requested route is absent',
        'Session required': 'Profile requires an active session',
        'Authentication failed: invalid credentials': 'Sign-in blocked after credential verification',
        'User authentication successful': 'Session issued for accepted credentials',
        'Session valid': 'Profile loaded with valid session',
        'Access denied to /admin': 'Administrative role required',
        'Session revoked': 'Active session invalidated',
        'Database query completed successfully': 'Probe query returned the expected value',
        'Database connection failed': 'Storage backend refused the connection probe',
    },
    'control': {
        'Normal request completed': 'Landing endpoint responded',
        'Resource not found': 'Handler missing for requested resource',
        'Session required': 'No active identity on profile request',
        'Authentication failed: invalid credentials': 'Submitted secret did not match the account',
        'User authentication successful': 'Credentials verified and sign-in completed',
        'Session valid': 'Verified identity returned to client',
        'Access denied to /admin': 'Staff-only endpoint rejected this role',
        'Session revoked': 'Client signed out',
        'Database query completed successfully': 'Storage health query returned a result',
        'Database connection failed': 'Could not establish a session with the storage server',
    },
}

KNOWN_ROUTES = {'/', '/register', '/login', '/logout', '/me', '/admin', '/db'}
