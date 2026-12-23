"""INT-07: the Data sources page (`/data-sources`). Every signed-in user sees it: attribution belongs with the people
who use the data. The view model is `services/data_sources_service.build_page`; this route only renders it."""
from flask import Blueprint, current_app, render_template
from flask_login import login_required

from models import db

data_sources_bp = Blueprint('data_sources', __name__)


@data_sources_bp.route('/data-sources')
@login_required
def index():
    from services.data_sources_service import build_page
    page = build_page(db.session, current_app.config['SETTINGS_SERVICE'])
    return render_template('data_sources/index.html', page=page)
