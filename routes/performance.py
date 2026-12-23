from flask import Blueprint, render_template, request, current_app
from flask_login import login_required
from utils.helpers import get_date_range
from routes.dashboard import get_cached_products

performance_bp = Blueprint('performance', __name__)


@performance_bp.route('/performance')
@login_required
def leaderboard_page():
    start, end, month = get_date_range(request)

    # Use cached products
    products = get_cached_products()['products']

    # Out-of-development projects leave the leaderboard entirely: they would
    # otherwise hand their owner the per-project volume bonus and the
    # oldest-finding penalty for work nobody is doing.
    from services.scope_service import metric_scope
    leaderboard = calculate_performance(metric_scope(products))
    return render_template('performance.html', leaderboard=leaderboard, start_date=start, end_date=end, current_month=month)


def calculate_performance(products):
    scores = {}
    from datetime import datetime, date
    from services.access_service import get_all_grantees_bulk, _rank
    from models import db, User

    min_rank = _rank('developer')

    # One bulk read of every project's grants, and one read of the users they name (held in `users`: the session's
    # identity map only weakly references them): the page ran 560 statements, per project and per user.
    project_ids = [p['info']['id'] for p in products]
    grantees_by_project = get_all_grantees_bulk(project_ids)
    granted_user_ids = {uid for rows in grantees_by_project.values() for uid, level in rows if _rank(level) >= min_rank}
    for p in products:                      # the contact fallback below reads these when a project has no grant
        if not any(_rank(level) >= min_rank for _uid, level in grantees_by_project.get(p['info']['id'], [])):
            contacts = p['info']['contacts']
            granted_user_ids.update(str(c) for c in (contacts.get('manager_id'), contacts.get('technical_id')) if c is not None)
    users = {}
    if granted_user_ids:
        users = {u.id: u for u in db.session.query(User).filter(User.id.in_([str(u) for u in granted_user_ids])).all()}

    for p in products:
        p_id = p['info']['id']
        name = p['info']['name']
        rate = p['stats']['rate']
        breaches = p['stats']['breaches']
        active = p['stats']['active']
        mitigated = p['stats']['mitigated']

        # Parse oldest finding date
        oldest_str = p['stats'].get('oldest_finding_date')
        oldest_date = datetime.fromisoformat(oldest_str).date() if oldest_str else None

        # Resolve grantees for product via RBAC (developer+ only -- a plain
        # 'viewer' grant is read-only visibility, not a scoring-worthy
        # contribution to the product's security posture)
        grantees = [(uid, level) for uid, level in grantees_by_project.get(p_id, []) if _rank(level) >= min_rank]
        candidate_entries = []
        if grantees:
            for uid, level in grantees:
                u = users.get(uid) or db.session.get(User, uid)
                if not u or u.role == 'deactivated':
                    continue
                user_name = u.name or (u.email.split('@')[0] if u.email else 'User')
                role = "Owner" if level == 'owner' else "Developer"
                candidate_entries.append((user_name, u.id, role))
        else:
            # Fallback to product contacts if no RBAC grants exist
            manager_name = p['info']['contacts']['manager']
            manager_id = p['info']['contacts']['manager_id']
            technical_name = p['info']['contacts']['technical']
            technical_id = p['info']['contacts']['technical_id']
            manager_user = (users.get(str(manager_id)) or db.session.get(User, str(manager_id))) if manager_id is not None else None
            technical_user = (users.get(str(technical_id)) or db.session.get(User, str(technical_id))) if technical_id is not None else None
            if manager_name and "Unassigned" not in manager_name and not (manager_user and manager_user.role == 'deactivated'):
                candidate_entries.append((manager_name, manager_id, "Owner"))
            if technical_name and "Unassigned" not in technical_name and not (technical_user and technical_user.role == 'deactivated'):
                candidate_entries.append((technical_name, technical_id, "Developer"))

        for user, uid, role in candidate_entries:
            if not user or "Unassigned" in user:
                continue
            if user not in scores:
                scores[user] = {
                    "name": user,
                    "user_id": uid,
                    "points": 0,
                    "projects": 0,
                    "breaches": 0,
                    "active": 0,
                    "mitigated": 0,
                    "total_findings": 0,
                    "total_rate": 0,
                    "oldest_finding": None,
                    "managed": [],
                    "developed": []
                }
            if role == "Owner":
                if name not in scores[user]["managed"]:
                    scores[user]["managed"].append(name)
                continue

            # Only accumulate stats for Developers
            if name not in scores[user]["developed"]:
                scores[user]["projects"] += 1
                scores[user]["total_rate"] += rate
                scores[user]["breaches"] += breaches
                scores[user]["active"] += active
                scores[user]["mitigated"] += mitigated
                scores[user]["total_findings"] += (active + mitigated)

                # Track oldest finding across all projects
                if oldest_date:
                    curr_oldest = scores[user]["oldest_finding"]
                    if not curr_oldest or oldest_date < curr_oldest:
                        scores[user]["oldest_finding"] = oldest_date

                scores[user]["developed"].append(name)

    # Finalize scores
    leaderboard = []
    today = date.today()

    for user, data in scores.items():
        # 1. Efficiency Rate (Global Mitigation Rate: Total Mitigated / Total Findings)
        if data["total_findings"] > 0:
            avg_efficiency = round((data["mitigated"] / data["total_findings"]) * 100, 1)
        else:
            avg_efficiency = 0.0

        # 2. Compliance Rate (Global)
        total_issues = data["active"]
        if total_issues > 0:
            compliance_rate = max(0, (total_issues - data["breaches"]) / total_issues * 100)
        elif data["projects"] > 0:
            # Developer with 0 active issues -> 100% compliant
            compliance_rate = 100.0
        else:
            # Pure Owner (0 projects) -> 0% score impact
            compliance_rate = 0.0

        # 3. Volume Bonus (+1 per project, max 20)
        total_project_count = data["projects"] + len(data["managed"])
        volume_bonus = min(total_project_count, 20)

        # 4. Oldest Finding Penalty
        penalty = 0
        if data["oldest_finding"]:
            age_days = (today - data["oldest_finding"]).days
            if age_days > 90:
                penalty = int((age_days - 90) / 10)

        # Final Score Formula: Avg(Efficiency, Compliance) + Bonus - Penalty
        base_score = (avg_efficiency + compliance_rate) / 2
        final_score = base_score + volume_bonus - penalty

        leaderboard.append({
            "name": user,
            "user_id": data["user_id"],
            "points": int(final_score),
            "breaches": data["breaches"],
            "avg_efficiency": avg_efficiency,
            "compliance_rate": round(compliance_rate, 1),
            "penalty": penalty,
            "managed": data["managed"],
            "developed": data["developed"]
        })

    # Sort by points descending
    leaderboard.sort(key=lambda x: x['points'], reverse=True)
    return leaderboard
