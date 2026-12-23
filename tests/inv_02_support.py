"""INV-02: the fixtures `tests/test_inv_02_sbom_export.py` and `tests/test_inv_02_vex_mapping.py` share (the SBOM-01
fixtures plus risk acceptances, false positives and scan imports). Not a test module."""
import json
from datetime import date, datetime

from sqlalchemy import text

from tests.inventory_match_support import InventoryBase

PERSON = 'inv02-ada'


class Inv02Base(InventoryBase):

    def setUp(self):
        from models import db
        with self.app.app_context():
            with db.engine.begin() as conn:
                for table in ('n_risk_acceptance_finding', 'n_risk_acceptance', 'n_false_positive_finding',
                              'n_false_positive', 'n_test_import'):
                    conn.execute(text(f'DELETE FROM {table}'))
                conn.execute(text("DELETE FROM n_app_user WHERE username LIKE 'inv02-%'"))
        super().setUp()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def person(self):
        from models.native import NativeAppUser
        row = NativeAppUser(username=PERSON, first_name='Ada', last_name='Lovelace', email='inv02-ada@test.com')
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def imported(self, test, tool_version):
        """A scan import of `test` that carries the scanner's version; returns `test`."""
        from models.native import NativeTestImport
        self.db.session.add(NativeTestImport(test_id=test.id, scan_metadata={'tool_version': tool_version}))
        self.db.session.commit()
        return test

    def accept(self, finding, origin='human', status='approved', name='Accepted', expires=date(2027, 3, 31),
               approved_at=datetime(2026, 9, 1, 10, 0), owner=None):
        """A risk acceptance over `finding` (its flag set), with a proof and a recommendation that must never leave."""
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name=name, owner_id=owner.id if owner else None, proof='SECRET-PROOF-TEXT',
                                  security_recommendation='SECRET-RECOMMENDATION', expiration_date=expires,
                                  origin=origin, status=status, approved_at=approved_at)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        finding.risk_accepted = True
        self.db.session.commit()
        return ra

    def false_positive(self, finding, justification='lookups are not compiled', review=date(2027, 1, 15),
                       retired=False):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        fp = NativeFalsePositive(name='FP', justification=justification, review_date=review)
        if retired:
            fp.retired_at = datetime(2026, 10, 1)
        self.db.session.add(fp)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding.id))
        finding.false_p = True
        self.db.session.commit()
        return fp

    def bom(self, env=None, include_vex=True, **kwargs):
        from services import cyclonedx_export_service as svc
        return svc.build_bom(self.db.session, env or self.env1, include_vex=include_vex, **kwargs)

    def entries(self, env=None):
        """{finding id: vulnerability entry} of the VEX section."""
        found = {}
        for entry in self.bom(env)['vulnerabilities']:
            props = {p['name']: p['value'] for p in entry['properties']}
            found[int(props['secops:finding_id'])] = entry
        return found

    @staticmethod
    def dumped(document):
        return json.dumps(document)
