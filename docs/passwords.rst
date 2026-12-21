Password Policy and Password Changes
====================================

Directories that enforce password expiry or lockout can tell the client why a
bind failed, or that a password is about to expire, with the password policy
control (`draft-behera-ldap-password-policy`_). Without it, an expired password
looks the same to the user as a typo. Set
:setting:`AUTH_LDAP_PASSWORD_POLICY_CONTROL` to ask the server for this
information:

.. code-block:: python

    AUTH_LDAP_PASSWORD_POLICY_CONTROL = True

.. _draft-behera-ldap-password-policy: https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy


Reacting to the policy at login
-------------------------------

When the server returns policy information for the user's bind, the backend
sends the :data:`django_auth_ldap.backend.password_policy` signal with a
:class:`~django_auth_ldap.backend.PasswordPolicy`. The only change to whether a
login succeeds is a bind the server accepts only for a password change
(``CHANGE_AFTER_RESET``, or ``PASSWORD_EXPIRED`` on a successful bind), which
now fails authentication. Otherwise a receiver is where the application decides
what to tell the user. For example, to remember the reason in the session:

.. code-block:: python

    from django.dispatch import receiver

    from django_auth_ldap.backend import PasswordPolicyError, password_policy


    @receiver(password_policy)
    def remember_password_policy(sender, ldap_user, request, policy, **kwargs):
        if request is None or not hasattr(request, "session"):
            return

        if (
            policy.error == PasswordPolicyError.CHANGE_AFTER_RESET
            or policy.grace_authns_remaining
        ):
            # The server still accepts the old password for a change.
            request.session["password_change_required"] = True
        elif (
            policy.error == PasswordPolicyError.PASSWORD_EXPIRED
            or policy.grace_authns_remaining == 0
        ):
            # Only an administrator can reset the password now.
            request.session["password_expired"] = True
        elif policy.time_before_expiration is not None:
            request.session["password_expires_in"] = policy.time_before_expiration

The login view can then redirect to the change page during grace logins or
after a reset, and otherwise tell the user that the password has expired. Clear
these keys before each login attempt, so an earlier attempt can't leave a
stale message. Once the grace logins are used up, or the policy allows none,
the server rejects the old password, so
:meth:`~django_auth_ldap.backend.LDAPBackend.change_password` fails too and
only an administrator reset helps.

The signal is also sent for failed binds, and policy information on a failed
bind is not proof that the password was correct: some servers check expiry and
lockout before the password. Showing it tells whoever typed the username that
the account exists and is expired or locked. If that matters, act only on
policy information from successful logins.


Changing the password
---------------------

:meth:`~django_auth_ldap.backend.LDAPBackend.change_password` changes the
password with the Password Modify extended operation (:rfc:`3062`). The server
hashes the new password according to its own configuration, and applies its
own quality rules. It binds as the user with the old password first, so it
works for a user who isn't logged in, as long as the server still accepts that
bind (during grace logins or after a reset). The reason for a rejected change
is only available with :setting:`AUTH_LDAP_PASSWORD_POLICY_CONTROL` enabled.

.. code-block:: python

    from django import forms
    from django.contrib.auth import get_backends

    from django_auth_ldap.backend import (
        LDAPBackend,
        PasswordChangeError,
        PasswordPolicyError,
    )

    MESSAGES = {
        PasswordPolicyError.PASSWORD_TOO_SHORT: "The new password is too short.",
        PasswordPolicyError.PASSWORD_IN_HISTORY: "You have used that password before.",
        PasswordPolicyError.PASSWORD_TOO_YOUNG: "Your password was changed too recently.",
        PasswordPolicyError.INSUFFICIENT_PASSWORD_QUALITY: "The new password is too weak.",
    }


    class LDAPPasswordChangeForm(forms.Form):
        username = forms.CharField()
        old_password = forms.CharField(strip=False, widget=forms.PasswordInput)
        new_password = forms.CharField(strip=False, widget=forms.PasswordInput)

        def clean(self):
            data = super().clean()
            if self.errors:
                return data
            backend = next(b for b in get_backends() if isinstance(b, LDAPBackend))
            try:
                backend.change_password(
                    data["username"], data["old_password"], data["new_password"]
                )
            except PasswordChangeError as e:
                policy = e.password_policy
                raise forms.ValidationError(
                    MESSAGES.get(policy and policy.error, "The password could not be changed.")
                )
            return data

The username is the LDAP username, as typed at login. For a logged-in user,
use ``request.user.ldap_username`` instead of asking for it. Don't show the
exception's message or its ``__cause__`` to users: they can tell an unknown
username from a wrong password.

The old password is checked with a bind of its own, not through
:func:`~django.contrib.auth.authenticate`, so the
:data:`~django.contrib.auth.signals.user_login_failed` signal isn't sent and
login throttles such as django-axes don't count these attempts. Rate-limit the
view, and send ``user_login_failed`` yourself if failed attempts should count
(``e.__cause__`` is :exc:`ldap.INVALID_CREDENTIALS` for a wrong old password).
The server's own lockout still applies. Use
:func:`~django.contrib.auth.decorators.login_required` for voluntary changes,
and keep an anonymous change page for expired and reset passwords only.

Django's own :class:`~django.contrib.auth.forms.PasswordChangeForm` only
changes the password stored in the Django database, which LDAP users don't use.


Server notes
------------

OpenLDAP
    Load the ``ppolicy`` overlay and give users a policy. Users need write
    access to their own ``userPassword`` for :rfc:`3062` changes.
    ``ACCOUNT_LOCKED`` is only returned with ``olcPPolicyUseLockout``, which
    slapo-ppolicy(5) notes tells an attacker that the account is locked.

FreeIPA
    FreeIPA only enforces expiry on LDAP binds when the password policy has a
    grace login limit of 0 or more (``ipa pwpolicy-mod --gracelimit``). With the
    default of -1, a bind with an expired password succeeds and no policy
    information is returned. Every bind against an expired account uses a grace
    login, even one with a wrong password, so anyone who knows the username can
    use them up. Once they are used up, FreeIPA returns ``PASSWORD_EXPIRED``
    even for a wrong password. The grace login count is kept separately on each
    server. A locked account is reported as ``unwillingToPerform`` without
    policy information, which goes to the
    :data:`~django_auth_ldap.backend.ldap_error` signal.

OpenDJ and servers derived from it
    A grace login is reported as ``PASSWORD_EXPIRED`` on a successful bind,
    together with the number of grace logins left, and the connection is
    restricted to a password change. The login fails, and the receiver above
    sends the user to the change page.

Grace logins
    Every bind with an expired password uses a grace login, including binds by
    applications that don't send the control.
    :meth:`~django_auth_ldap.backend.LDAPBackend.change_password` binds again
    on every attempt, including attempts the server then rejects, and a login
    that reports 0 grace logins left leaves none for the change. Allow for a
    login and a few change attempts when you set the grace limit, and check the
    new password in the form first, for example with a confirmation field and
    Django password validators that match the directory policy.

LDAP proxies
    Proxies that do their own bind to the directory, such as the Duo
    Authentication Proxy, may not pass the control back.

Active Directory
    Active Directory supports neither the control nor :rfc:`3062`.
