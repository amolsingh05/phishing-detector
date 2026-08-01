from datetime import datetime
import json
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default='user') # 'user' or 'admin'
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    scans = db.relationship('ScanHistory', backref='user', lazy='dynamic', cascade='all, delete-orphan')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == 'admin'

    def __repr__(self):
        return f'<User {self.username} ({self.role})>'

class ScanHistory(db.Model):
    __tablename__ = 'scan_history'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True) # None for anonymous/guest scans
    scan_type = db.Column(db.String(20), nullable=False) # 'email' or 'url'
    input_content = db.Column(db.Text, nullable=False)
    result = db.Column(db.String(20), nullable=False) # 'Phishing' or 'Legitimate'
    confidence_score = db.Column(db.Float, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False) # 'Low', 'Medium', 'High', 'Critical'
    risk_factors_json = db.Column(db.Text, default='[]')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def set_triggers(self, triggers_list):
        self.risk_factors_json = json.dumps(triggers_list)

    def get_triggers(self):
        try:
            return json.loads(self.risk_factors_json) if self.risk_factors_json else []
        except Exception:
            return []

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Guest/API',
            'scan_type': self.scan_type,
            'input_content': self.input_content[:150] + ('...' if len(self.input_content) > 150 else ''),
            'full_content': self.input_content,
            'result': self.result,
            'confidence_score': self.confidence_score,
            'risk_level': self.risk_level,
            'triggers': self.get_triggers(),
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S')
        }

class SystemLog(db.Model):
    __tablename__ = 'system_logs'

    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    @staticmethod
    def log(action, details=None):
        entry = SystemLog(action=action, details=details)
        db.session.add(entry)
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
