import os
import uuid
import difflib
import random
import requests
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-this-in-render-env')

# Use Supabase PostgreSQL in cloud, fallback to local SQLite
db_url = os.environ.get('DATABASE_URL', 'sqlite:///campus_connect_v2.db')
if db_url.startswith('postgres://'):
    db_url = db_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10 MB

SUPABASE_URL = os.environ.get('SUPABASE_URL', '').rstrip('/')
SUPABASE_SERVICE_KEY = os.environ.get('SUPABASE_SERVICE_ROLE_KEY', '')
SUPABASE_BUCKET = os.environ.get('SUPABASE_BUCKET', 'campus-uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp'}
DONATION_AGE_DAYS = 90

db = SQLAlchemy(app)
serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])

# --- MODELS ---

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    username = db.Column(db.String(150), nullable=True)
    password = db.Column(db.String(200), nullable=True)
    is_admin = db.Column(db.Boolean, default=False)
    karma = db.Column(db.Integer, default=0)
    items = db.relationship('Item', backref='author', lazy=True, cascade="all, delete")

class Item(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(10), nullable=False)  # Lost or Found
    category = db.Column(db.String(50), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(500), nullable=False)
    location = db.Column(db.String(100), nullable=False)
    lat = db.Column(db.String(50), nullable=True)
    lng = db.Column(db.String(50), nullable=True)
    pin = db.Column(db.String(10), nullable=True)
    donation_status = db.Column(db.String(20), nullable=False, default='none')  # none | eligible | donated
    donated_at = db.Column(db.DateTime, nullable=True)
    donation_notes = db.Column(db.String(255), nullable=True)
    image_file = db.Column(db.String(500), nullable=False, default='')
    is_urgent = db.Column(db.Boolean, default=False)
    is_resolved = db.Column(db.Boolean, default=False)
    contact_info = db.Column(db.String(100), nullable=False)
    date_posted = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

class ClaimLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    item_id = db.Column(db.Integer, db.ForeignKey('item.id'), nullable=False)
    claimed_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    verified_name = db.Column(db.String(150), nullable=False)
    verification_method = db.Column(db.String(50), nullable=False, default='digilocker_sandbox')
    handover_note = db.Column(db.String(255), nullable=True)
    claimed_at = db.Column(db.DateTime, default=datetime.utcnow)

    item = db.relationship('Item', backref=db.backref('claim_logs', lazy=True, cascade='all, delete'))
    claimant = db.relationship('User', foreign_keys=[claimed_by_id])

# --- HELPERS ---

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def upload_to_supabase(file_storage):
    """Uploads an image to Supabase Storage and returns its public URL."""
    if not SUPABASE_URL or not SUPABASE_SERVICE_KEY:
        return ''
    ext = secure_filename(file_storage.filename).rsplit('.', 1)[-1].lower()
    object_name = f"{uuid.uuid4().hex}.{ext}"
    upload_url = f"{SUPABASE_URL}/storage/v1/object/{SUPABASE_BUCKET}/{object_name}"
    headers = {
        "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
        "Content-Type": file_storage.mimetype or "image/jpeg",
    }
    resp = requests.post(upload_url, headers=headers, data=file_storage.read(), timeout=15)
    resp.raise_for_status()
    return f"{SUPABASE_URL}/storage/v1/object/public/{SUPABASE_BUCKET}/{object_name}"

def make_token(user_id):
    return serializer.dumps({'uid': user_id})

def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth = request.headers.get('Authorization', '')
        if not auth.startswith('Bearer '):
            return jsonify({'error': 'Missing bearer token'}), 401
        token = auth.split(' ', 1)[1].strip()
        try:
            data = serializer.loads(token, max_age=60 * 60 * 24 * 30)  # 30 days
            user = User.query.get(data.get('uid'))
            if not user:
                return jsonify({'error': 'User not found'}), 401
        except (BadSignature, SignatureExpired):
            return jsonify({'error': 'Invalid or expired token'}), 401
        return fn(user, *args, **kwargs)
    return wrapper

def sync_donation_eligibility():
    cutoff = datetime.utcnow() - timedelta(days=DONATION_AGE_DAYS)
    stale = Item.query.filter(
        Item.type == 'Found',
        Item.is_resolved == False,
        Item.donation_status == 'none',
        Item.date_posted <= cutoff
    ).all()
    if stale:
        for item in stale:
            item.donation_status = 'eligible'
        db.session.commit()

def active_display_filter():
    return (
        (Item.is_resolved == False) &
        (Item.donation_status.notin_(['eligible', 'donated']))
    )

def serialize_item(item, include_pin=False):
    data = {
        'id': item.id,
        'type': item.type,
        'category': item.category,
        'name': item.name,
        'description': item.description,
        'location': item.location,
        'lat': item.lat,
        'lng': item.lng,
        'image_url': item.image_file,
        'is_urgent': item.is_urgent,
        'is_resolved': item.is_resolved,
        'donation_status': item.donation_status,
        'contact_info': item.contact_info,
        'date_posted': item.date_posted.isoformat(),
        'author_username': item.author.username if item.author else '',
    }
    if include_pin:
        data['pin'] = item.pin
    return data

def get_match_score(item1, item2):
    if item1.category != item2.category:
        return 0
    t1 = f"{item1.name} {item1.description}".lower()
    t2 = f"{item2.name} {item2.description}".lower()
    text_score = difflib.SequenceMatcher(None, t1, t2).ratio() * 70
    loc_score = 0
    if item1.location and item2.location:
        loc_score = difflib.SequenceMatcher(None, item1.location.lower(), item2.location.lower()).ratio() * 30
    return round(text_score + loc_score)

with app.app_context():
    db.create_all()

# --- API V1 ROUTES ---

@app.route('/api/v1/health')
def health():
    return jsonify({'status': 'ok'})

@app.route('/api/v1/auth/register', methods=['POST'])
def api_register():
    body = request.get_json(force=True)
    username = (body.get('username') or '').strip()
    email = (body.get('email') or '').strip().lower()
    password = body.get('password') or ''
    if not username or not email or len(password) < 8:
        return jsonify({'error': 'Provide username, email, and password (8+ chars).'}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'Email already registered.'}), 409

    user = User(
        username=username,
        email=email,
        password=generate_password_hash(password, method='scrypt'),
        is_admin=(email == 'admin@campus.com' or User.query.count() == 0),
        karma=0
    )
    db.session.add(user)
    db.session.commit()
    return jsonify({
        'token': make_token(user.id),
        'user': {'id': user.id, 'username': user.username, 'email': user.email, 'is_admin': user.is_admin, 'karma': user.karma}
    }), 201

@app.route('/api/v1/auth/login', methods=['POST'])
def api_login():
    body = request.get_json(force=True)
    email = (body.get('email') or '').strip().lower()
    password = body.get('password') or ''
    user = User.query.filter_by(email=email).first()
    if not user or not user.password or not check_password_hash(user.password, password):
        return jsonify({'error': 'Invalid email or password.'}), 401
    return jsonify({
        'token': make_token(user.id),
        'user': {'id': user.id, 'username': user.username, 'email': user.email, 'is_admin': user.is_admin, 'karma': user.karma}
    })

@app.route('/api/v1/items', methods=['GET'])
@token_required
def api_items(current_user):
    sync_donation_eligibility()
    category = request.args.get('category')
    q = (request.args.get('q') or '').strip()
    query = Item.query.filter(active_display_filter())
    if category and category != 'All':
        query = query.filter_by(category=category)
    if q:
        query = query.filter(Item.name.ilike(f'%{q}%') | Item.description.ilike(f'%{q}%'))
    items = query.order_by(Item.is_urgent.desc(), Item.date_posted.desc()).all()
    return jsonify([serialize_item(i, include_pin=(i.user_id == current_user.id)) for i in items])

@app.route('/api/v1/items', methods=['POST'])
@token_required
def api_report_item(current_user):
    image_url = ''
    file = request.files.get('file')
    if file and file.filename and allowed_file(file.filename):
        image_url = upload_to_supabase(file)

    pin = str(random.randint(1000, 9999))
    area = (request.form.get('area') or '').strip()
    specifics = (request.form.get('specific_location') or '').strip()
    location_text = f"{area} - {specifics}".strip(' -')

    new_item = Item(
        type=request.form['type'],
        category=request.form['category'],
        name=request.form['name'],
        description=request.form['description'],
        location=location_text,
        lat=request.form.get('lat'),
        lng=request.form.get('lng'),
        contact_info=request.form['contact_info'],
        image_file=image_url,
        pin=pin,
        is_urgent=request.form.get('is_urgent', 'false').lower() == 'true',
        author=current_user
    )
    db.session.add(new_item)
    db.session.commit()

    search_type = 'Found' if new_item.type == 'Lost' else 'Lost'
    candidates = Item.query.filter(Item.type == search_type, active_display_filter()).all()
    matches = []
    for c in candidates:
        score = get_match_score(new_item, c)
        if score >= 35:
            matches.append({'score': score, 'item': serialize_item(c)})
    matches.sort(key=lambda x: x['score'], reverse=True)

    return jsonify({'item': serialize_item(new_item, include_pin=True), 'matches': matches}), 201

@app.route('/api/v1/claim', methods=['POST'])
@token_required
def api_claim(current_user):
    body = request.get_json(force=True)
    pin_input = (body.get('pin') or '').strip()
    provider = body.get('verification_provider', 'digilocker')
    verified_name = ' '.join((body.get('verified_name') or '').split())
    handover_note = (body.get('handover_note') or '').strip() or None

    if len(verified_name) < 2:
        return jsonify({'error': 'Please provide a verified name (no ID number stored).'}), 400

    found_item = Item.query.filter_by(pin=pin_input, is_resolved=False).first()
    if not found_item:
        return jsonify({'error': 'Invalid PIN or item already resolved.'}), 404
    if found_item.user_id == current_user.id:
        return jsonify({'error': 'You cannot claim your own item.'}), 400

    method_map = {
        'digilocker': 'digilocker_sandbox',
        'campus_id': 'campus_id_check',
        'in_person': 'in_person_desk_check',
    }

    found_item.is_resolved = True
    found_item.donation_status = 'none'
    found_item.author.karma += 20

    db.session.add(ClaimLog(
        item_id=found_item.id,
        claimed_by_id=current_user.id,
        verified_name=verified_name,
        verification_method=method_map.get(provider, 'digilocker_sandbox'),
        handover_note=handover_note
    ))
    db.session.commit()
    return jsonify({'message': f"Claimed '{found_item.name}' as {verified_name}.", 'item_id': found_item.id})

@app.route('/api/v1/admin/overview', methods=['GET'])
@token_required
def api_admin_overview(current_user):
    if not current_user.is_admin:
        return jsonify({'error': 'Admin access required.'}), 403
    sync_donation_eligibility()

    eligible = Item.query.filter_by(type='Found', donation_status='eligible', is_resolved=False).all()
    donated = Item.query.filter_by(type='Found', donation_status='donated').all()
    logs = ClaimLog.query.order_by(ClaimLog.claimed_at.desc()).all()

    return jsonify({
        'eligible_items': [serialize_item(i) for i in eligible],
        'donated_items': [serialize_item(i) for i in donated],
        'claim_logs': [
            {
                'id': l.id,
                'item_name': l.item.name if l.item else f'#{l.item_id}',
                'claimant_username': l.claimant.username if l.claimant else f'User #{l.claimed_by_id}',
                'verified_name': l.verified_name,
                'verification_method': l.verification_method,
                'handover_note': l.handover_note,
                'claimed_at': l.claimed_at.isoformat()
            } for l in logs
        ]
    })

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))