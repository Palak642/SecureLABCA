from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import InputRequired, Length, Email, ValidationError, Regexp
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your_secret_key_here'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

csrf = CSRFProtect(app)
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)


# Registration form with strong password and email validation
class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[InputRequired(), Length(min=4, max=150)])
    email = StringField('Email', validators=[
        InputRequired(),
        Email(message='Invalid email address.'),
        Length(max=150),
        Regexp(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$', message='Enter a valid email address.')
    ])
    password = PasswordField('Password', validators=[
        InputRequired(),
        Length(min=12, max=100, message='Password must be at least 12 characters.'),
        Regexp(r'.*[A-Z].*', message='Password must contain at least one uppercase letter.'),
        Regexp(r'.*[a-z].*', message='Password must contain at least one lowercase letter.'),
        Regexp(r'.*[0-9].*', message='Password must contain at least one digit.'),
        Regexp(r'.*[^A-Za-z0-9].*', message='Password must contain at least one special character.')
    ])
    submit = SubmitField('Register')

    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('Username already exists.')

    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('Email already registered.')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[InputRequired(), Length(min=4, max=150)])
    password = PasswordField('Password', validators=[InputRequired(), Length(min=12, max=100)])
    submit = SubmitField('Login')

# Account lockout mechanism
from datetime import datetime, timedelta
from collections import defaultdict
FAILED_LOGINS = defaultdict(list)  # {username: [datetime, ...]}
LOCKOUT_TIME = timedelta(minutes=10)
MAX_FAILED_ATTEMPTS = 5

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        hashed_password = generate_password_hash(form.password.data)
        new_user = User(username=form.username.data, email=form.email.data, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    username = form.username.data
    now = datetime.now()
    # Clean up old failed attempts
    if username in FAILED_LOGINS:
        FAILED_LOGINS[username] = [t for t in FAILED_LOGINS[username] if now - t < LOCKOUT_TIME]
        if len(FAILED_LOGINS[username]) >= MAX_FAILED_ATTEMPTS:
            flash('Account locked due to too many failed attempts. Try again later.', 'danger')
            return render_template('login.html', form=form)
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and check_password_hash(user.password, form.password.data):
            session['user_id'] = user.id
            session['username'] = user.username
            FAILED_LOGINS[username] = []  # Reset on successful login
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            FAILED_LOGINS[username].append(now)
            flash('Invalid username or password.', 'danger')
    return render_template('login.html', form=form)

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Please log in to access the dashboard.', 'warning')
        return redirect(url_for('login'))
    return render_template('dashboard.html', username=session['username'])

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

if __name__ == '__main__':
    if not os.path.exists('users.db'):
        with app.app_context():
            db.create_all()
    app.run(debug=True)
