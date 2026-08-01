import os
import csv
import io
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, Response
from flask_login import LoginManager, login_user, logout_user, login_required, current_user

from models import db, User, ScanHistory, SystemLog
from detector import predict_email, predict_url

app = Flask(__name__)
app.config['SECRET_KEY'] = 'phishing-detector-secret-key-9988'
app.config['SQLALCHEMY_DATABASE_URI'] = f"sqlite:///{os.path.join(os.path.dirname(__file__), 'database.db')}"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

login_manager = LoginManager()
login_manager.login_view = 'login'
login_manager.login_message_category = 'warning'
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash("Administrator access required for this page.", "danger")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

# ---------------------------------------------------------
# DATABASE INITIALIZATION & DEFAULT SEEDING
# ---------------------------------------------------------
def init_db_data():
    with app.app_context():
        db.create_all()
        # Seed default Admin if missing
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(username='admin', email='admin@cyberguard.ai', role='admin')
            admin.set_password('admin123')
            db.session.add(admin)

        # Seed default test user if missing
        test_user = User.query.filter_by(username='analyst').first()
        if not test_user:
            test_user = User(username='analyst', email='analyst@secops.org', role='user')
            test_user.set_password('user123')
            db.session.add(test_user)

        db.session.commit()

        # Seed sample scan history if empty
        if ScanHistory.query.count() == 0:
            sample_scans = [
                ('email', 'URGENT: Your account has been suspended! Click here to verify credentials immediately', 'Phishing', 98.5, 'Critical', ['Urgent Language', 'Account Suspended Threat'], admin.id, 1),
                ('url', 'http://192.168.1.1/paypal-login-verify/account-update.php', 'Phishing', 99.2, 'Critical', ['Host is IP address', 'Insecure HTTP', 'Banking Keyword'], admin.id, 2),
                ('email', 'Hi team, attached is the meeting agenda for tomorrow sprint planning at 10 AM.', 'Legitimate', 96.1, 'Low', ['Standard Work Communication'], admin.id, 3),
                ('url', 'https://github.com/login', 'Legitimate', 99.8, 'Low', ['Official HTTPS Domain'], test_user.id, 4),
                ('url', 'http://chase-bank-online-verification.top/confirm-ssn', 'Phishing', 97.4, 'Critical', ['Suspicious TLD (.top)', 'Insecure HTTP'], test_user.id, 5)
            ]
            
            base_time = datetime.utcnow()
            for stype, content, res, conf, rlevel, trigs, uid, days_ago in sample_scans:
                sh = ScanHistory(
                    scan_type=stype,
                    input_content=content,
                    result=res,
                    confidence_score=conf,
                    risk_level=rlevel,
                    user_id=uid,
                    timestamp=base_time - timedelta(days=days_ago, hours=stype.__len__())
                )
                sh.set_triggers(trigs)
                db.session.add(sh)

            SystemLog.log("System Initialized", "Database tables and initial demonstration data seeded.")
            db.session.commit()

# ---------------------------------------------------------
# ROUTE HANDLERS
# ---------------------------------------------------------

@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username_or_email = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        user = User.query.filter((User.username == username_or_email) | (User.email == username_or_email)).first()
        if user and user.check_password(password):
            login_user(user, remember=True)
            SystemLog.log("User Login", f"User '{user.username}' logged in.")
            flash(f"Welcome back, {user.username}!", "success")
            next_page = request.args.get('next')
            return redirect(next_page or url_for('dashboard'))
        
        flash("Invalid username/email or password.", "danger")

    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not username or not email or not password:
            flash("All fields are required.", "warning")
            return render_template('register.html')

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template('register.html')

        if User.query.filter_by(username=username).first():
            flash("Username already taken. Please choose another.", "warning")
            return render_template('register.html')

        if User.query.filter_by(email=email).first():
            flash("Email address already registered.", "warning")
            return render_template('register.html')

        user = User(username=username, email=email, role='user')
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        SystemLog.log("User Registration", f"New user registered: '{user.username}'.")
        flash("Account created successfully! You can now log in.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    username = current_user.username
    logout_user()
    SystemLog.log("User Logout", f"User '{username}' logged out.")
    flash("You have been logged out.", "info")
    return redirect(url_for('login'))

# ---------------------------------------------------------
# DETECTION API ENDPOINT
# ---------------------------------------------------------
@app.route('/api/detect', methods=['POST'])
def api_detect():
    data = request.get_json(silent=True) or request.form
    scan_type = data.get('type', 'email').lower()
    content = data.get('content', '').strip()

    if not content:
        return jsonify({'status': 'error', 'message': 'Scan content cannot be empty.'}), 400

    if scan_type == 'email':
        prediction = predict_email(content)
    elif scan_type == 'url':
        prediction = predict_url(content)
    else:
        return jsonify({'status': 'error', 'message': 'Invalid scan type specified.'}), 400

    if 'error' in prediction:
        return jsonify({'status': 'error', 'message': prediction['error']}), 400

    # Save to Scan History
    user_id = current_user.id if current_user.is_authenticated else None
    history_entry = ScanHistory(
        user_id=user_id,
        scan_type=scan_type,
        input_content=content,
        result=prediction['result'],
        confidence_score=prediction['confidence'],
        risk_level=prediction['risk_level']
    )
    history_entry.set_triggers(prediction['triggers'])
    db.session.add(history_entry)
    
    SystemLog.log("Phishing Scan Executed", f"Type: {scan_type.upper()} | Result: {prediction['result']} ({prediction['confidence']}%)")
    db.session.commit()

    prediction['status'] = 'success'
    prediction['scan_id'] = history_entry.id
    return jsonify(prediction)

# ---------------------------------------------------------
# HISTORY & EXPORT ROUTES
# ---------------------------------------------------------
@app.route('/history')
def history():
    search_query = request.args.get('search', '').strip()
    filter_type = request.args.get('type', 'all')
    filter_result = request.args.get('result', 'all')

    query = ScanHistory.query

    # If normal user (not admin), show only their scans
    if not (current_user.is_authenticated and current_user.is_admin):
        if current_user.is_authenticated:
            query = query.filter_by(user_id=current_user.id)
        else:
            query = query.filter_by(user_id=None)

    if filter_type in ['email', 'url']:
        query = query.filter_by(scan_type=filter_type)

    if filter_result in ['Phishing', 'Legitimate']:
        query = query.filter_by(result=filter_result)

    if search_query:
        query = query.filter(ScanHistory.input_content.contains(search_query))

    scans = query.order_by(ScanHistory.timestamp.desc()).all()
    return render_template('history.html', scans=scans, search=search_query, filter_type=filter_type, filter_result=filter_result)

@app.route('/api/history/export')
def export_history():
    query = ScanHistory.query
    if not (current_user.is_authenticated and current_user.is_admin):
        if current_user.is_authenticated:
            query = query.filter_by(user_id=current_user.id)
        else:
            query = query.filter_by(user_id=None)

    scans = query.order_by(ScanHistory.timestamp.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Timestamp', 'User', 'Type', 'Result', 'Confidence (%)', 'Risk Level', 'Content', 'Triggers'])

    for s in scans:
        writer.writerow([
            s.id,
            s.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            s.user.username if s.user else 'Guest',
            s.scan_type.upper(),
            s.result,
            s.confidence_score,
            s.risk_level,
            s.input_content,
            '; '.join(s.get_triggers())
        ])

    response = Response(output.getvalue(), mimetype='text/csv')
    response.headers["Content-Disposition"] = "attachment; filename=phishing_scan_history.csv"
    return response

@app.route('/history/delete/<int:scan_id>', methods=['POST'])
@login_required
def delete_scan(scan_id):
    scan = ScanHistory.query.get_or_404(scan_id)
    if not current_user.is_admin and scan.user_id != current_user.id:
        flash("Unauthorized to delete this scan record.", "danger")
        return redirect(url_for('history'))

    db.session.delete(scan)
    db.session.commit()
    flash("Scan record deleted.", "success")
    return redirect(url_for('history'))

# ---------------------------------------------------------
# ADMIN DASHBOARD & ANALYTICS API
# ---------------------------------------------------------
@app.route('/admin')
@admin_required
def admin_dashboard():
    total_users = User.query.count()
    total_scans = ScanHistory.query.count()
    phishing_count = ScanHistory.query.filter_by(result='Phishing').count()
    legit_count = ScanHistory.query.filter_by(result='Legitimate').count()
    email_scans = ScanHistory.query.filter_by(scan_type='email').count()
    url_scans = ScanHistory.query.filter_by(scan_type='url').count()

    recent_logs = SystemLog.query.order_by(SystemLog.timestamp.desc()).limit(15).all()
    users_list = User.query.order_by(User.created_at.desc()).all()

    return render_template('admin.html',
                           total_users=total_users,
                           total_scans=total_scans,
                           phishing_count=phishing_count,
                           legit_count=legit_count,
                           email_scans=email_scans,
                           url_scans=url_scans,
                           recent_logs=recent_logs,
                           users=users_list)

@app.route('/api/admin/stats')
@admin_required
def admin_stats_api():
    total_scans = ScanHistory.query.count()
    phishing_count = ScanHistory.query.filter_by(result='Phishing').count()
    legit_count = ScanHistory.query.filter_by(result='Legitimate').count()
    email_scans = ScanHistory.query.filter_by(scan_type='email').count()
    url_scans = ScanHistory.query.filter_by(scan_type='url').count()

    # Risk level distribution
    risk_dist = {
        'Critical': ScanHistory.query.filter_by(risk_level='Critical').count(),
        'High': ScanHistory.query.filter_by(risk_level='High').count(),
        'Medium': ScanHistory.query.filter_by(risk_level='Medium').count(),
        'Low': ScanHistory.query.filter_by(risk_level='Low').count()
    }

    return jsonify({
        'total_scans': total_scans,
        'phishing_count': phishing_count,
        'legit_count': legit_count,
        'email_scans': email_scans,
        'url_scans': url_scans,
        'risk_distribution': risk_dist
    })

@app.route('/admin/user/toggle-role/<int:user_id>', methods=['POST'])
@admin_required
def toggle_user_role(user_id):
    if user_id == current_user.id:
        flash("You cannot change your own admin status.", "warning")
        return redirect(url_for('admin_dashboard'))

    user = User.query.get_or_404(user_id)
    user.role = 'user' if user.role == 'admin' else 'admin'
    db.session.commit()
    SystemLog.log("User Role Changed", f"Role for '{user.username}' changed to '{user.role}'.")
    flash(f"Updated role for {user.username} to {user.role.upper()}.", "success")
    return redirect(url_for('admin_dashboard'))

# Initialization trigger
init_db_data()

if __name__ == '__main__':
    app.run(debug=True, host='127.0.0.1', port=5000)
