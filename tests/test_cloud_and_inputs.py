import base64
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from cloud import Azure, AzureTokenFailure, BlobStore, RemoteHTTPFailure, FOUNDATION_ENVIRONMENTS
from enrollment_contract import validate_enrollment
from protocol import Rejected
from pipeline import SmokeFailure, smoke

def fake_oidc_token():
    claims={"iss":"https://token.actions.githubusercontent.com","sub":"repo:idejon-lab@123/platform-configs@456:environment:foundation-plan","aud":"api://AzureADTokenExchange"}
    payload=base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    return 'header.'+payload+'.signature'

OIDC_ENV = {
    'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://token.example/oidc',
    'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'fixture',
    'GITHUB_REPOSITORY_OWNER_ID': '123',
    'GITHUB_REPOSITORY_ID': '456',
}

class StubAzure:
    config = {'artifact_storage':{'account_name':'fixtureaccount'}}
    def token(self, scope):
        return 'fixture-token'

class BlobAdapterTests(unittest.TestCase):
    def test_claim_uses_server_conditional_create(self):
        store = BlobStore(StubAzure(), 'fixture-consumption')
        with patch('cloud.request') as request:
            store.create('foundation/123/1/consumed.json', b'{}')
            args, kw = request.call_args
            self.assertEqual(kw['method'],'PUT')
            self.assertEqual(kw['headers']['If-None-Match'],'*')
            self.assertEqual(kw['headers']['x-ms-blob-type'],'BlockBlob')
            self.assertNotIn('sig=',args[0])
    def test_blob_failure_does_not_retry_unconditionally(self):
        store = BlobStore(StubAzure(), 'fixture-consumption')
        with patch('cloud.request',side_effect=Rejected('conditional rejected')) as request:
            with self.assertRaises(Rejected): store.create('foundation/123/1/consumed.json', b'{}')
            self.assertEqual(request.call_count,1)
    def test_path_traversal_and_sas_rejected(self):
        store = BlobStore(StubAzure(), 'fixture-consumption')
        for value in ['../x','/x','x?sig=secret','x#fragment']:
            with self.assertRaises(Rejected): store.url(value)
    def test_live_policy_must_be_locked_not_local_boolean(self):
        config={'tenant_id':'11111111-1111-1111-1111-111111111111','subscription_id':'22222222-2222-2222-2222-222222222222','identities':{'foundation_apply':{'client_id':'33333333-3333-3333-3333-333333333333'}},'artifact_storage':{'account_name':'fixtureaccount','resource_group_name':'fixture-group'},'replay_protection_verified':True}
        azure=Azure(config,'foundation_apply')
        for value in [{'state':'Unlocked','immutabilityPeriodSinceCreationInDays':1},{'state':'Locked','immutabilityPeriodSinceCreationInDays':0}]:
            with patch.object(azure,'token',return_value='fixture'),patch('cloud.request',return_value=json.dumps({'properties':value}).encode()),self.assertRaises(Rejected): azure.locked_days('fixture-consumption')
        with patch.object(azure,'token',return_value='fixture'),patch('cloud.request',return_value=b'{"properties":{"state":"Locked","immutabilityPeriodSinceCreationInDays":1}}'):
            self.assertEqual(azure.locked_days('fixture-consumption'),1)
    def test_oidc_exchange_failure_has_safe_stage(self):
        config={'tenant_id':'11111111-1111-1111-1111-111111111111','identities':{'foundation_plan':{'client_id':'33333333-3333-3333-3333-333333333333'}}}
        azure=Azure(config,'foundation_plan')
        responses=[Rejected('private token endpoint detail'), json.dumps({'value':fake_oidc_token()}).encode(), Rejected('private AAD response')]
        expected=['github-oidc-token','entra-token-exchange']
        for failure,stage in zip(([responses[0]],[responses[1],responses[2]]),expected):
            with self.subTest(stage=stage), patch.dict('os.environ',OIDC_ENV,clear=True), patch('cloud.request',side_effect=failure):
                with self.assertRaises(AzureTokenFailure) as error: azure.token('https://storage.azure.com/.default')
                self.assertEqual(error.exception.stage,stage)
                self.assertNotIn('private',str(error.exception))

    def test_oidc_failure_exposes_only_http_status_and_aadsts_code(self):
        config={'tenant_id':'11111111-1111-1111-1111-111111111111','identities':{'foundation_plan':{'client_id':'33333333-3333-3333-3333-333333333333'}}}
        azure=Azure(config,'foundation_plan')
        with patch.dict('os.environ',OIDC_ENV,clear=True), patch('cloud.request',side_effect=[json.dumps({'value':fake_oidc_token()}).encode(),RemoteHTTPFailure(400,'AADSTS70021')]):
            with self.assertRaises(AzureTokenFailure) as error: azure.token('https://storage.azure.com/.default')
        self.assertEqual(error.exception.stage,'entra-token-exchange')
        self.assertEqual(error.exception.status,400)
        self.assertEqual(error.exception.safe_code,'AADSTS70021')
        self.assertEqual(error.exception.claims,{'token_format':True,'issuer':True,'subject':True,'audience':True})
        self.assertNotIn('fixture-oidc-token',str(error.exception))

class LiveOperatorSourceTests(unittest.TestCase):
    def azure(self):
        config={'tenant_id':'11111111-1111-1111-1111-111111111111','subscription_id':'22222222-2222-2222-2222-222222222222','identities':{'foundation_plan':{'client_id':'33333333-3333-3333-3333-333333333333'}}}
        return Azure(config,'foundation_plan')
    def rule(self,**changes):
        props={'access':'Allow','direction':'Inbound','protocol':'Udp','destinationPortRange':'51820','sourceAddressPrefix':'203.0.113.7/32'}
        props.update(changes)
        return json.dumps({'properties':props}).encode()
    def read(self,body):
        azure=self.azure()
        with patch.object(azure,'token',return_value='fixture'),patch('cloud.request',return_value=body) as call:
            result=azure.live_operator_cidrs('rg-fixture','idejon-lab')
        self.assertIn('/networkSecurityGroups/nsg-idejon-lab-hub-nva/securityRules/wireguard',call.call_args.args[0])
        return result
    def test_reads_single_and_multiple_sources(self):
        self.assertEqual(self.read(self.rule()),['203.0.113.7/32'])
        self.assertEqual(self.read(self.rule(sourceAddressPrefix=None,sourceAddressPrefixes=['203.0.113.7/32','198.51.100.0/24'])),['203.0.113.7/32','198.51.100.0/24'])
    def test_missing_rule_means_first_deploy(self):
        azure=self.azure()
        with patch.object(azure,'token',return_value='fixture'),patch('cloud.request',side_effect=RemoteHTTPFailure(404)):
            self.assertIsNone(azure.live_operator_cidrs('rg-fixture','idejon-lab'))
    def test_other_http_failures_are_not_treated_as_first_deploy(self):
        azure=self.azure()
        with patch.object(azure,'token',return_value='fixture'),patch('cloud.request',side_effect=RemoteHTTPFailure(403)),self.assertRaises(RemoteHTTPFailure):
            azure.live_operator_cidrs('rg-fixture','idejon-lab')
    def test_broad_or_non_ip_sources_and_altered_rules_are_rejected(self):
        for changes in ({'sourceAddressPrefix':'*'},{'sourceAddressPrefix':'Internet'},{'sourceAddressPrefix':'0.0.0.0/0'},
                        {'sourceAddressPrefix':'10.0.0.0/8'},{'sourceAddressPrefix':'2001:db8::/32'},{'sourceAddressPrefix':'203.0.113.7'+'/33'},
                        {'access':'Deny'},{'protocol':'Tcp'},{'destinationPortRange':'22'},{'direction':'Outbound'}):
            with self.subTest(changes=changes),self.assertRaises(Rejected):
                self.read(self.rule(**changes))

class EnrollmentTests(unittest.TestCase):
    def fixture(self):
        config={'schema_version':1,'tenant_id':'11111111-1111-1111-1111-111111111111','enrollment_client_id':'33333333-3333-3333-3333-333333333333','vault_uri':'https://fixturevault.vault.azure.net','secret_name':'arc-github-app','secret_version':'a'*32,'github_owner':'idejon-lab','execution_repository':'platform-execution','controller_namespace':'arc-systems','runner_namespace':'arc-runners','pool_name':'alz-mgmt-dev','controller_image':'ghcr.io/actions/gha-runner-scale-set-controller:0.13.0@sha256:'+'b'*64,'runner_image':'ghcr.io/idejon-lab/terraform-runner@sha256:'+'c'*64,'source_commit':'d'*40}
        bootstrap={'tenant_id':config['tenant_id'],'identities':{'enrollment':{'client_id':config['enrollment_client_id']}},'vault':{'uri':config['vault_uri']+'/','arc_secret_name':'arc-github-app'},'artifact_storage':{'account_name':'fixtureaccount','bootstrap_artifacts_container':'runner-bootstrap'}}
        tfvars={'bootstrap_artifacts':{'account_name':'fixtureaccount','container_name':'runner-bootstrap'},'runner_bootstrap':{'config_json':json.dumps(config),'bundle_url':'https://fixtureaccount.blob.core.windows.net/runner-bootstrap/bundle.tar.gz','bundle_sha256':'e'*64}}
        return config,bootstrap,tfvars
    def test_first_install_allows_absent_or_null_enrollment(self):
        config,bootstrap,tfvars=self.fixture()
        tfvars['runner_bootstrap']=None
        self.assertIsNone(validate_enrollment(tfvars,bootstrap))
        del tfvars['runner_bootstrap']
        self.assertIsNone(validate_enrollment(tfvars,bootstrap))
    def test_non_null_bootstrap_never_bypasses_strict_admission(self):
        config,bootstrap,tfvars=self.fixture()
        for value in [False, {}, {'config_json':'{}'}, 'pending']:
            tfvars['runner_bootstrap']=value
            with self.subTest(value=value),self.assertRaises(Rejected): validate_enrollment(tfvars,bootstrap)
    def test_first_install_still_binds_artifact_target(self):
        config,bootstrap,tfvars=self.fixture()
        tfvars['runner_bootstrap']=None
        tfvars['bootstrap_artifacts']['container_name']='other-container'
        with self.assertRaises(Rejected): validate_enrollment(tfvars,bootstrap)
    def test_valid_exact_config_json(self):
        config,bootstrap,tfvars=self.fixture()
        self.assertEqual(validate_enrollment(tfvars,bootstrap),config)
    def test_schema_fields_cannot_smuggle_private_key(self):
        config,bootstrap,tfvars=self.fixture()
        config['github_app_private_key']='private-fixture'
        tfvars['runner_bootstrap']['config_json']=json.dumps(config)
        with self.assertRaises(Rejected): validate_enrollment(tfvars,bootstrap)
    def test_identity_target_mismatch(self):
        config,bootstrap,tfvars=self.fixture()
        bootstrap['identities']['enrollment']['client_id']='44444444-4444-4444-4444-444444444444'
        with self.assertRaises(Rejected): validate_enrollment(tfvars,bootstrap)
    def test_sas_bundle_and_mutable_image_rejected(self):
        config,bootstrap,tfvars=self.fixture()
        tfvars['runner_bootstrap']['bundle_url']+='?sig=secret'
        with self.assertRaises(Rejected): validate_enrollment(tfvars,bootstrap)
        config['runner_image']='ghcr.io/idejon-lab/terraform-runner:latest'
        tfvars['runner_bootstrap']['bundle_url']=tfvars['runner_bootstrap']['bundle_url'].split('?')[0]
        tfvars['runner_bootstrap']['config_json']=json.dumps(config)
        with self.assertRaises(Rejected): validate_enrollment(tfvars,bootstrap)

class SmokeFailureTests(unittest.TestCase):
    def test_failed_create_never_deletes_unowned_probe(self):
        class Store:
            def create(self,key,value): raise Rejected('secret storage detail')
            def headers(self): return {}
            def url(self,key): return 'https://storage.invalid/' + key
        class FakeAzure:
            def __init__(self,*args): pass
            def store(self,container): return Store()
            def token(self,scope): return 'fake-token'
        config={'backend':{'storage_account_name':'fixtureaccount','container_name':'fixture-state'},
                'artifact_storage':{'account_name':'fixtureaccount'}}
        with patch('pipeline.Azure',FakeAzure), patch('pipeline.request') as request:
            with self.assertRaises(SmokeFailure) as failure:
                smoke(config)
        self.assertEqual(failure.exception.stage,'blob-create')
        self.assertFalse(failure.exception.cleanup_failed)
        self.assertNotIn('secret storage detail',str(failure.exception))
        request.assert_not_called()


class IdentityTests(unittest.TestCase):
    def test_all_foundation_identities_present(self):
        self.assertIn("foundation_plan", FOUNDATION_ENVIRONMENTS)
        self.assertIn("approval_writer", FOUNDATION_ENVIRONMENTS)
        self.assertIn("foundation_apply", FOUNDATION_ENVIRONMENTS)

    def test_identity_to_environment_mapping(self):
        self.assertEqual(FOUNDATION_ENVIRONMENTS["foundation_plan"], "foundation-plan")
        self.assertEqual(FOUNDATION_ENVIRONMENTS["approval_writer"], "foundation-apply")
        self.assertEqual(FOUNDATION_ENVIRONMENTS["foundation_apply"], "foundation-apply")
