from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin

db = SQLAlchemy()


class User(UserMixin, db.Model):
    """User model for authentication"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(150), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)

    def __repr__(self):
        return f'<User {self.username}>'


class ScanRecord(db.Model):
    """Model for storing file scan records"""
    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(255), nullable=False)
    saved_filename = db.Column(db.String(255))
    extension = db.Column(db.String(10))
    file_size = db.Column(db.String(50))
    file_hash = db.Column(db.String(64))
    status = db.Column(db.String(20), nullable=False)
    reason = db.Column(db.String(255))
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(45))

    def __repr__(self):
        return f'<ScanRecord {self.original_filename} - {self.status}>'
