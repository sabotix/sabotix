"""Shared fixtures for the ISSUE-AUTOBIND-01 part A tests: INTG-12's rule case (a migrated schema, an admin, a Project with
an environment whose repository address is `https://gitlab.example.com/grp/app`, a saved GitLab connection for that
host with Issues on, people with each access level, findings and rules on demand), with the Project's binding removed
and the switch `ISSUE_AUTO_TARGET_ENABLED` on. Nothing leaves the process: the tracker is the recording fake."""
from tests.intg05_support import BindingCase
from tests.intg12_support import RuleCase

SWITCH = 'ISSUE_AUTO_TARGET_ENABLED'
ADDRESS = 'https://gitlab.example.com/grp/app'


class AutoMixin:
    """The helpers of both cases; `self.settings`, `self.binding()`, `self.environment_id` come from `BindingCase`."""

    # -- the Project -----------------------------------------------------------------------------------------------

    def unbind(self):
        row = self.binding()
        if row is not None:
            self.db.session.delete(row)
            self.db.session.commit()

    def auto(self, on):
        self.settings.set(SWITCH, 'true' if on else 'false')

    def address(self, uri):
        """The repository address of the Project's first environment (None clears it)."""
        from models.native import NativeEnvironment
        self.db.session.get(NativeEnvironment, self.environment_id).source_code_management_uri = uri
        self.db.session.commit()

    def add_environment(self, uri, name='second'):
        from models.native import NativeEnvironment
        self.db.session.add(NativeEnvironment(name=name, product_id=self.project_id, source_code_management_uri=uri))
        self.db.session.commit()

    def other_project(self, name, uri):
        """A second Project with one environment at `uri`; its id."""
        from models.native import NativeEnvironment, NativeProject, NativeProduct
        portfolio = self.db.session.query(NativeProduct).first()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=uri))
        self.db.session.commit()
        return project.id

    # -- the answer ------------------------------------------------------------------------------------------------

    def resolved(self, project_id=None, **kwargs):
        from services import issue_target_service as targets
        self.db.session.expire_all()
        return targets.resolve_target(project_id or self.project_id, **kwargs)

    def decision(self, ref, tracker_type='gitlab'):
        from services.issue_target_service import creation_decision
        self.db.session.expire_all()
        return creation_decision(self.project_id, tracker_type, ref)

    def destinations(self, project_ids=None):
        from services import issue_rule_service as rules
        self.db.session.expire_all()
        return rules.destinations_for(self.db.session, project_ids or [self.project_id])


class PageCase(AutoMixin, BindingCase):
    """INTG-05's binding case (the real findings service, as the project page needs it), no binding, switch on."""

    def setUp(self):
        super().setUp()
        self.auto(True)


class AutoCase(AutoMixin, RuleCase):
    """INTG-12's rule case with the Project's binding removed and the switch on."""

    def setUp(self):
        super().setUp()
        self.unbind()
        self.auto(True)

    def deliver_recording(self):
        """`deliver()`, remembering which (type, connection id) the delivery asked a tracker for; the fake carries the
        connection id the way a saved connection's adapter does (`issue_link.connection_id` is read from it)."""
        from services.issue_delivery_service import Pacer, deliver_issue_obligations
        from tests.test_intg_02_outbox_delivery import FakeClock
        asked = []
        clock = FakeClock()
        pacer = Pacer(clock=clock, sleep=clock.sleep)

        def get_tracker(tracker_type, connection_id=None):
            asked.append((tracker_type, connection_id))
            self.tracker.connection_id = connection_id
            return self.tracker
        deliver_issue_obligations(self.app, pacer=pacer, clock=clock, owner='autobind', recover=False,
                                  get_tracker=get_tracker)
        return asked
