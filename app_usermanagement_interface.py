"""Administrative management of the same CSV accounts used by login."""

import csv

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

import app_start_login_register as auth
from user_store import read_accounts, save_accounts, user_store_lock

usermanagement_routes = Blueprint("usermanagement_routes", __name__)


@usermanagement_routes.get("/usermanagement")
@auth.role_required("admin")
def usermanagement():
    try:
        with user_store_lock:
            actor = auth.get_session_email(request.cookies.get("logged_in"))
            accounts = read_accounts(auth.CSV_FILE)
            if actor not in accounts or accounts[actor][2] != "admin":
                return "Administrator access required.", 403
    except (OSError, UnicodeError, csv.Error):
        current_app.logger.exception("Could not read the account file")
        return "User accounts are temporarily unavailable.", 503

    return render_template(
        "usermanagement.html",
        accounts=[(email, row[2]) for email, row in accounts.items()],
        current_email=actor,
    )


def _update_accounts(role):
    """Apply one explicit role or remove the selected accounts when role is None."""
    selected = set(request.form.getlist("users"))
    if not selected or "" in selected:
        return "Select at least one account.", 400
    try:
        with user_store_lock:
            actor = auth.get_session_email(request.cookies.get("logged_in"))
            if actor in selected:
                return "You cannot change your own account here.", 400

            accounts = read_accounts(auth.CSV_FILE)
            if actor not in accounts or accounts[actor][2] != "admin":
                return "Administrator access required.", 403
            if not selected.issubset(accounts):
                return "The account list changed. Refresh the page and try again.", 409

            changed = {email for email in selected if accounts[email][2] != role}
            for email in changed:
                if role is None:
                    del accounts[email]
                else:
                    accounts[email][2] = role
            if changed:
                save_accounts(auth.CSV_FILE, accounts)
                for email in changed:
                    auth.revoke_user_credentials(email)
    except (OSError, UnicodeError, csv.Error):
        current_app.logger.exception("Could not update the account file")
        return "User accounts are temporarily unavailable.", 503

    action = "removed" if role is None else f"assigned role {role} to"
    for email in changed:
        auth.log_event(f"Admin {actor} {action} {email}")
    if changed:
        message = "Selected accounts removed." if role is None else f"Role set to {role}."
        flash(message + " Affected users have been signed out.", "success")
    else:
        flash("Selected accounts already have that role.", "success")
    return redirect(url_for(".usermanagement"), code=303)


@usermanagement_routes.post("/remove_users")
@auth.role_required("admin")
def remove_users():
    return _update_accounts(None)


@usermanagement_routes.post("/change_rank")
@auth.role_required("admin")
def change_rank():
    roles = request.form.getlist("role")
    if len(roles) != 1 or roles[0] not in {"admin", "user"}:
        return "Choose one valid role.", 400
    return _update_accounts(roles[0])


if __name__ == "__main__":
    auth.app.register_blueprint(usermanagement_routes)
    auth.app.run(port=5000)
