UPDATE api_role_policies p JOIN roles r ON r.id=p.role_id
SET p.minute_limit=NULL,p.daily_limit=NULL,p.lifetime_limit=NULL
WHERE r.code='admin';
