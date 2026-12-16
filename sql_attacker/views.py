from .guardrails import AuthorizationError, ScopeViolationError, check_authorization, check_scope
from django.shortcuts import render, get_object_or_404, redirect
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.utils import timezone
from django.db.models import Count, Q
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
import json
import logging
import os
import tempfile

from .models import SQLInjectionTask, SQLInjectionResult
from .tasks import sql_injection_task, sql_injection_task_with_selection
from .sqli_engine import SQLInjectionEngine
from .param_discovery import ParameterDiscoveryEngine
from .oob_payloads import OOBPayloadGenerator, DatabaseType as OOBDatabaseType
from response_analyser.analyse import save_vulnerability
from .client_side import (
    ClientSideScanOrchestrator,
    ScanConfiguration,
    ScanType
)
from .client_side.orchestrator import ScanResults

# Configure logging
logger = logging.getLogger(__name__)

# Maximum length for OOB payload strings stored in the database.
# Keeps stored evidence concise and prevents overly large DB entries.
_EAGER_MODE_TASK_ID = 'eager-mode'


def _get_default_data_to_exfiltrate(db_type):
    """
    Helper function to get default data expression for OOB exfiltration.
    
    Args:
        db_type: OOBDatabaseType enum value or None
        
    Returns:
        Default SQL expression to exfiltrate based on database type
    """
    # Default expressions that work across databases
    DEFAULT_EXFIL_EXPRESSIONS = {
        OOBDatabaseType.MSSQL: '@@version',
        OOBDatabaseType.ORACLE: 'user',
        OOBDatabaseType.MYSQL: '@@version'
    }
    
    if db_type is None:
        # If no specific DB type, use generic expression
        return 'user'
    
    return DEFAULT_EXFIL_EXPRESSIONS.get(db_type, 'user')


def _map_visual_evidence_to_fields(visual_evidence: dict) -> dict:
    """
    Map a ``visual_evidence`` package (as returned by
    :meth:`~sql_attacker.evidence_capture.VisualEvidenceCapture.get_evidence_package`)
    to :class:`~sql_attacker.models.SQLInjectionResult` model field values.

    This adapter is only intended to be applied to **verified** results.
    Callers are responsible for gating on ``verified=True`` before calling this
    function.

    Returns a dict suitable for passing to ``SQLInjectionResult.objects.create``
    or for updating an existing instance.
    """
    screenshots = visual_evidence.get('screenshots', []) or []
    gif_path = visual_evidence.get('gif')
    timeline = visual_evidence.get('timeline', []) or []

    fields: dict = {
        'screenshots': screenshots or None,
        'evidence_timeline': timeline or None,
    }

    # Choose the primary visual artifact deterministically: prefer GIF over a
    # raw screenshot because it conveys the full attack sequence.
    if gif_path:
        fields['gif_evidence'] = gif_path
        fields['visual_proof_path'] = gif_path
        fields['visual_proof_type'] = 'gif'
        try:
            fields['visual_proof_size'] = os.path.getsize(gif_path)
        except OSError:
            pass
    elif screenshots:
        primary = screenshots[0]
        fields['visual_proof_path'] = primary
        fields['visual_proof_type'] = 'screenshot'
        try:
            fields['visual_proof_size'] = os.path.getsize(primary)
        except OSError:
            pass

    return fields


def _db_type_to_oob_db_type(db_type_str: str):
    """
    Map a free-form database type string (as stored in SQLInjectionResult.database_type)
    to an OOBDatabaseType enum value, or None if unrecognised.

    Args:
        db_type_str: String such as 'mysql', 'mssql', 'oracle', 'unknown', etc.

    Returns:
        OOBDatabaseType enum member, or None.
    """
    mapping = {
        'mysql': OOBDatabaseType.MYSQL,
        'mariadb': OOBDatabaseType.MYSQL,
        'mssql': OOBDatabaseType.MSSQL,
        'sqlserver': OOBDatabaseType.MSSQL,
        'oracle': OOBDatabaseType.ORACLE,
    }
    return mapping.get((db_type_str or '').lower().strip())


def dashboard(request):
    """
    Dashboard view showing SQL injection attack tasks and statistics.
    """
    tasks = SQLInjectionTask.objects.all()
    
    # Filter by status
    status_filter = request.GET.get('status')
    if status_filter:
        tasks = tasks.filter(status=status_filter)
    
    # Get statistics
    total_tasks = SQLInjectionTask.objects.count()
    pending_tasks = SQLInjectionTask.objects.filter(status='pending').count()
    running_tasks = SQLInjectionTask.objects.filter(status='running').count()
    completed_tasks = SQLInjectionTask.objects.filter(status='completed').count()
    failed_tasks = SQLInjectionTask.objects.filter(status='failed').count()
    
    total_vulns = SQLInjectionResult.objects.count()
    exploitable_vulns = SQLInjectionResult.objects.filter(is_exploitable=True).count()
    
    # Get recent results
    recent_results = SQLInjectionResult.objects.select_related('task').order_by('-detected_at')[:10]
    
    # Union-based PoC results with stored HTML evidence
    union_poc_results = (
        SQLInjectionResult.objects
        .select_related('task')
        .filter(injection_type='union_based')
        .order_by('-detected_at')[:20]
    )

    # Results with OOB findings generated
    oob_results = (
        SQLInjectionResult.objects
        .select_related('task')
        .exclude(oob_findings__isnull=True)
        .order_by('-detected_at')[:20]
    )

    # Injection type statistics
    injection_stats = SQLInjectionResult.objects.values('injection_type').annotate(
        count=Count('id')
    ).order_by('-count')

    # Manipulator integration context
    from .manipulator_integration import get_manipulator_context
    manipulator_ctx = get_manipulator_context()

    context = {
        'tasks': tasks[:20],  # Limit for performance
        'total_tasks': total_tasks,
        'pending_tasks': pending_tasks,
        'running_tasks': running_tasks,
        'completed_tasks': completed_tasks,
        'failed_tasks': failed_tasks,
        'total_vulns': total_vulns,
        'exploitable_vulns': exploitable_vulns,
        'recent_results': recent_results,
        'union_poc_results': union_poc_results,
        'oob_results': oob_results,
        'injection_stats': injection_stats,
        'status_choices': SQLInjectionTask.STATUS_CHOICES,
        **manipulator_ctx,
    }
    
    return render(request, 'sql_attacker/dashboard.html', context)


def task_create(request):
    """
    Form view for creating a new SQL injection attack task.
    """
    if request.method == 'POST':
        # Parse form data
        target_url = request.POST.get('target_url')
        http_method = request.POST.get('http_method', 'GET')
        
        # Parse JSON fields
        get_params = request.POST.get('get_params', '{}')
        post_params = request.POST.get('post_params', '{}')
        cookies = request.POST.get('cookies', '{}')
        headers = request.POST.get('headers', '{}')
        
        try:
            get_params = json.loads(get_params) if get_params else {}
            post_params = json.loads(post_params) if post_params else {}
            cookies = json.loads(cookies) if cookies else {}
            headers = json.loads(headers) if headers else {}
        except json.JSONDecodeError:
            return render(request, 'sql_attacker/task_create.html', {
                'error': 'Invalid JSON format in parameters'
            })
        
        # Guardrails: explicit authorization + scope, BEFORE any task is created
        try:
            check_authorization(authorized=request.POST.get('confirm_authorized') == 'on')
            check_scope(target_url, allowed_domains=[], block_private_ips=True)
        except (AuthorizationError, ScopeViolationError) as e:
            return render(request, 'sql_attacker/task_create.html', {'error': f'Blocked by guardrails: {e}'})

        # Create task
        task = SQLInjectionTask.objects.create(
            target_url=target_url,
            http_method=http_method,
            get_params=get_params,
            post_params=post_params,
            cookies=cookies,
            headers=headers,
            enable_error_based=request.POST.get('enable_error_based') == 'on',
            enable_time_based=request.POST.get('enable_time_based') == 'on',
            enable_exploitation=request.POST.get('enable_exploitation') == 'on',
            auto_discover_params=request.POST.get('auto_discover_params', 'on') == 'on',
            require_confirmation=request.POST.get('require_confirmation') == 'on',  # NEW
            use_random_delays=request.POST.get('use_random_delays') == 'on',
            min_delay=float(request.POST.get('min_delay', 0.5)),
            max_delay=float(request.POST.get('max_delay', 2.0)),
            randomize_user_agent=request.POST.get('randomize_user_agent') == 'on',
            use_payload_obfuscation=request.POST.get('use_payload_obfuscation') == 'on',
            # NEW: Enhanced stealth options
            randomize_headers=request.POST.get('randomize_headers', 'on') == 'on',
            enable_jitter=request.POST.get('enable_jitter', 'on') == 'on',
            max_requests_per_minute=int(request.POST.get('max_requests_per_minute', 20)),
            max_retries=int(request.POST.get('max_retries', 3)),
            # OOB configuration (enabled by default)
            enable_oob=request.POST.get('enable_oob', 'on') == 'on',
            oob_attacker_host=request.POST.get('oob_attacker_host', '').strip(),
            oob_max_payloads=int(request.POST.get('oob_max_payloads', 5)),
            oob_max_retries=int(request.POST.get('oob_max_retries', 2)),
            oob_exfil_expression=request.POST.get('oob_exfil_expression', '').strip(),
            # Manipulator integration
            use_manipulator=request.POST.get('use_manipulator') == 'on',
            manipulator_encodings=request.POST.getlist('manipulator_encodings') or None,
            manipulator_trick_ids=[
                int(x) for x in request.POST.getlist('manipulator_trick_ids') if x.isdigit()
            ] or None,
        )
        
        # Execute task in background if requested
        if request.POST.get('execute_now') == 'on':
            sql_injection_task.delay(task.id)
        
        return redirect('sql_attacker:task_detail', pk=task.id)
    
    from .manipulator_integration import get_manipulator_context
    manipulator_ctx = get_manipulator_context()
    return render(request, 'sql_attacker/task_create.html', {
        'method_choices': SQLInjectionTask.METHOD_CHOICES,
        **manipulator_ctx,
    })


def task_detail(request, pk):
    """
    Detail view for a specific SQL injection attack task.
    """
    task = get_object_or_404(SQLInjectionTask, pk=pk)
    results = task.results.all()
    
    context = {
        'task': task,
        'results': results,
    }
    
    return render(request, 'sql_attacker/task_detail.html', context)


def task_list(request):
    """
    List view for all SQL injection attack tasks.
    """
    tasks = SQLInjectionTask.objects.all()
    
    # Apply filters
    status_filter = request.GET.get('status')
    if status_filter:
        tasks = tasks.filter(status=status_filter)
    
    search = request.GET.get('search')
    if search:
        tasks = tasks.filter(target_url__icontains=search)
    
    context = {
        'tasks': tasks[:100],  # Limit for performance
        'status_choices': SQLInjectionTask.STATUS_CHOICES,
    }
    
    return render(request, 'sql_attacker/task_list.html', context)


def result_detail(request, pk):
    """
    Detail view for a specific SQL injection result.
    """
    result = get_object_or_404(SQLInjectionResult, pk=pk)
    
    context = {
        'result': result,
    }
    
    return render(request, 'sql_attacker/result_detail.html', context)


def execute_task(task_id):
    """
    Execute SQL injection attack task in background.
    Delegates to the shared service layer.
    """
    from .services import execute_task as svc_execute_task
    return svc_execute_task(task_id)


def confirm_parameters(request, task_id):
    """
    View to confirm discovered parameters and continue or manually select parameters.
    """
    task = get_object_or_404(SQLInjectionTask, id=task_id)

    # Guard: if task is no longer awaiting confirmation, redirect to task detail
    if not task.awaiting_confirmation or task.status != 'awaiting_confirmation':
        return redirect('sql_attacker:task_detail', pk=task.id)

    if request.method == 'POST':
        # Guard against double-submission
        if not task.awaiting_confirmation or task.status != 'awaiting_confirmation':
            return redirect('sql_attacker:task_detail', pk=task.id)

        action = request.POST.get('action')
        
        if action == 'continue_automated':
            # User chose to continue with all discovered parameters
            task.awaiting_confirmation = False
            task.status = 'pending'  # Reset to pending so it can be executed
            task.save()
            
            # Re-execute the task in background
            sql_injection_task.delay(task.id)
            
            return redirect('sql_attacker:task_detail', pk=task.id)
            
        elif action == 'manual_selection':
            # User chose to manually select parameters
            selected_param_names = request.POST.getlist('selected_params')
            
            # Filter discovered params to only include selected ones
            if task.discovered_params:
                selected_params = [
                    p for p in task.discovered_params 
                    if p['name'] in selected_param_names
                ]
                task.selected_params = selected_params
            else:
                task.selected_params = []
            
            task.awaiting_confirmation = False
            task.status = 'pending'
            task.save()
            
            # Re-execute with selected parameters only
            sql_injection_task_with_selection.delay(task.id)
            
            return redirect('sql_attacker:task_detail', pk=task.id)
    
    # GET request - show confirmation page
    context = {
        'task': task,
        'discovered_params': task.discovered_params or [],
        'param_count': len(task.discovered_params) if task.discovered_params else 0,
    }
    
    return render(request, 'sql_attacker/confirm_parameters.html', context)


def execute_task_with_selection(task_id):
    """
    Execute task with manually selected parameters only.
    Delegates to the shared service layer.
    """
    from .services import execute_task_with_selection as svc_execute_task_with_selection
    return svc_execute_task_with_selection(task_id)



# REST API Views

@api_view(['GET', 'POST'])
def api_tasks(request):
    """
    REST API endpoint for listing and creating SQL injection tasks.
    
    GET: List all tasks
    POST: Create a new task
    """
    if request.method == 'GET':
        tasks = SQLInjectionTask.objects.all()[:50]
        data = [{
            'id': task.id,
            'target_url': task.target_url,
            'http_method': task.http_method,
            'status': task.status,
            'vulnerabilities_found': task.vulnerabilities_found,
            'created_at': task.created_at.isoformat(),
            'started_at': task.started_at.isoformat() if task.started_at else None,
            'completed_at': task.completed_at.isoformat() if task.completed_at else None,
        } for task in tasks]
        return Response(data)
    
    elif request.method == 'POST':
        try:
            _t = request.data.get('target_url')
            try:
                check_authorization(authorized=request.data.get('authorized') is True or request.data.get('confirm_authorized') is True)
                check_scope(_t, allowed_domains=[], block_private_ips=True)
            except (AuthorizationError, ScopeViolationError) as e:
                return Response({'error': f'Blocked by guardrails: {e}'}, status=status.HTTP_403_FORBIDDEN)
            task = SQLInjectionTask.objects.create(
                target_url=_t,
                http_method=request.data.get('http_method', 'GET'),
                level=int(request.data.get('level', 1) or 1),
                risk=int(request.data.get('risk', 1) or 1),
                enable_oob=request.data.get('enable_oob', True),
                oob_attacker_host=request.data.get('oob_attacker_host', ''),
                get_params=request.data.get('get_params', {}),
                post_params=request.data.get('post_params', {}),
                cookies=request.data.get('cookies', {}),
                headers=request.data.get('headers', {}),
                enable_error_based=request.data.get('enable_error_based', True),
                enable_time_based=request.data.get('enable_time_based', True),
                enable_exploitation=request.data.get('enable_exploitation', True),
                auto_discover_params=request.data.get('auto_discover_params', True),
                use_random_delays=request.data.get('use_random_delays', False),
                min_delay=request.data.get('min_delay', 0.5),
                max_delay=request.data.get('max_delay', 2.0),
                randomize_user_agent=request.data.get('randomize_user_agent', True),
                use_payload_obfuscation=request.data.get('use_payload_obfuscation', False),
            )
            
            # Execute immediately if requested
            if request.data.get('execute_now', False):
                sql_injection_task.delay(task.id)
            
            return Response({
                'id': task.id,
                'status': task.status,
                'message': 'Task created successfully'
            }, status=status.HTTP_201_CREATED)
        
        except Exception as e:
            return Response({
                'error': str(e)
            }, status=status.HTTP_400_BAD_REQUEST)


@api_view(['GET'])
def api_task_detail(request, pk):
    """
    REST API endpoint for retrieving task details and results.
    """
    try:
        task = SQLInjectionTask.objects.get(pk=pk)
        results = task.results.all()
        
        data = {
            'id': task.id,
            'target_url': task.target_url,
            'http_method': task.http_method,
            'status': task.status,
            'get_params': task.get_params,
            'post_params': task.post_params,
            'cookies': task.cookies,
            'headers': task.headers,
            'enable_error_based': task.enable_error_based,
            'enable_time_based': task.enable_time_based,
            'enable_exploitation': task.enable_exploitation,
            'auto_discover_params': task.auto_discover_params,
            'discovered_params': task.discovered_params,
            'use_random_delays': task.use_random_delays,
            'randomize_user_agent': task.randomize_user_agent,
            'use_payload_obfuscation': task.use_payload_obfuscation,
            'vulnerabilities_found': task.vulnerabilities_found,
            'created_at': task.created_at.isoformat(),
            'started_at': task.started_at.isoformat() if task.started_at else None,
            'completed_at': task.completed_at.isoformat() if task.completed_at else None,
            'error_message': task.error_message,
            'results': [{
                'id': result.id,
                'injection_type': result.injection_type,
                'vulnerable_parameter': result.vulnerable_parameter,
                'parameter_type': result.parameter_type,
                'parameter_source': result.parameter_source,
                'injection_location': result.injection_location,
                'test_payload': result.test_payload,
                'detection_evidence': result.detection_evidence,
                'evidence_packet': result.evidence_packet,
                'confidence_score': result.confidence_score,
                'confidence_rationale': result.confidence_rationale,
                'reproduction_steps': result.reproduction_steps,
                'is_exploitable': result.is_exploitable,
                'database_type': result.database_type,
                'database_version': result.database_version,
                'current_database': result.current_database,
                'current_user': result.current_user,
                'extracted_tables': result.extracted_tables,
                'severity': result.severity,
                'detected_at': result.detected_at.isoformat(),
            } for result in results]
        }
        
        return Response(data)
    
    except SQLInjectionTask.DoesNotExist:
        return Response({
            'error': 'Task not found'
        }, status=status.HTTP_404_NOT_FOUND)


@api_view(['GET'])
def api_task_status(request, pk):
    """
    REST API endpoint for retrieving task status with per-SQLi-type breakdown.
    
    Returns structured status information including which SQLi types were tested,
    which ones found vulnerabilities, and proof-of-concept details.
    
    Response format:
    {
        "status": "completed|running|failed|pending",
        "results": [
            {
                "type": "Error-Based",
                "tested": true,
                "vulnerable": false,
                "count": 0,
                "proof": null
            },
            {
                "type": "Time-Based",
                "tested": true,
                "vulnerable": true,
                "count": 2,
                "proof": {
                    "payload": "' AND SLEEP(5)--",
                    "parameter": "id",
                    "evidence": "Response delayed by 5.2 seconds"
                }
            }
        ]
    }
    """
    # Maximum length for truncating payload and evidence text in API responses
    MAX_TEXT_DISPLAY_LENGTH = 200
    
    try:
        task = SQLInjectionTask.objects.get(pk=pk)
        
        # Define all SQLi types that could be tested
        sqli_types = [
            ('error_based', 'Error-Based'),
            ('time_based', 'Time-Based'),
            ('union_based', 'UNION-Based'),
            ('boolean_based', 'Boolean-Based'),
            ('stacked_queries', 'Stacked Queries'),
        ]
        
        results_breakdown = []
        
        for injection_type_key, injection_type_display in sqli_types:
            # Check if this type was enabled for testing
            tested = False
            if injection_type_key == 'error_based':
                tested = task.enable_error_based
            elif injection_type_key == 'time_based':
                tested = task.enable_time_based
            elif injection_type_key in ['union_based', 'boolean_based', 'stacked_queries']:
                # These are tested when exploitation is enabled
                tested = task.enable_exploitation
            
            # Get results for this injection type
            type_results = task.results.filter(injection_type=injection_type_key)
            vulnerable = type_results.exists()
            count = type_results.count()
            
            # Get proof of concept from first result if available
            proof = None
            if vulnerable:
                first_result = type_results.first()
                proof = {
                    'payload': first_result.test_payload[:MAX_TEXT_DISPLAY_LENGTH],
                    'parameter': first_result.vulnerable_parameter,
                    'parameter_type': first_result.parameter_type,
                    'evidence': first_result.detection_evidence[:MAX_TEXT_DISPLAY_LENGTH],
                    'database_type': first_result.database_type,
                    'is_exploitable': first_result.is_exploitable,
                }
                
                # Add exploitation details if available
                if first_result.is_exploitable:
                    proof['database_version'] = first_result.database_version
                    proof['current_user'] = first_result.current_user
                    proof['current_database'] = first_result.current_database
                    
                    # Add sample extracted data if available
                    if first_result.extracted_tables:
                        proof['sample_tables'] = first_result.extracted_tables[:3] if isinstance(first_result.extracted_tables, list) else None
            
            results_breakdown.append({
                'type': injection_type_display,
                'tested': tested,
                'vulnerable': vulnerable,
                'count': count,
                'proof': proof
            })
        
        response = Response({
            'status': task.status,
            'started_at': task.started_at.isoformat() if task.started_at else None,
            'completed_at': task.completed_at.isoformat() if task.completed_at else None,
            'vulnerabilities_found': task.vulnerabilities_found,
            'error_message': task.error_message,
            'results': results_breakdown
        })

        # Prevent stale cached responses
        response['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        response['Pragma'] = 'no-cache'
        response['Expires'] = '0'

        return response
    
    except SQLInjectionTask.DoesNotExist:
        return Response({
            'error': 'Task not found'
        }, status=status.HTTP_404_NOT_FOUND)


@api_view(['POST'])
def api_task_execute(request, pk):
    """
    REST API endpoint for executing a task.
    """
    try:
        task = SQLInjectionTask.objects.get(pk=pk)
        
        try:
            check_scope(task.target_url, allowed_domains=[], block_private_ips=True)
        except ScopeViolationError as e:
            return Response({'error': f'Blocked by guardrails: {e}'}, status=status.HTTP_403_FORBIDDEN)
        if task.status == 'running':
            return Response({
                'error': 'Task is already running'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Execute in background
        sql_injection_task.delay(task.id)
        
        return Response({
            'id': task.id,
            'status': 'running',
            'message': 'Task execution started'
        })
    
    except SQLInjectionTask.DoesNotExist:
        return Response({
            'error': 'Task not found'
        }, status=status.HTTP_404_NOT_FOUND)


@api_view(['GET'])
def api_results(request):
    """
    REST API endpoint for listing all results.
    """
    results = SQLInjectionResult.objects.select_related('task').all()[:50]
    
    data = [{
        'id': result.id,
        'task_id': result.task.id,
        'target_url': result.task.target_url,
        'injection_type': result.injection_type,
        'vulnerable_parameter': result.vulnerable_parameter,
        'parameter_type': result.parameter_type,
        'parameter_source': result.parameter_source,
        'test_payload': result.test_payload,
        'is_exploitable': result.is_exploitable,
        'database_type': result.database_type,
        'severity': result.severity,
        'detected_at': result.detected_at.isoformat(),
    } for result in results]
    
    return Response(data)


@api_view(['GET'])
def api_union_poc_evidence(request, result_id):
    """
    Return the union-based SQL injection proof-of-concept HTML evidence for a result.

    This endpoint delivers captured visual evidence (an HTML evidence table) for
    a specific union-based SQL injection result.  The evidence is non-destructive:
    it was produced using SELECT/UNION payloads only – no data was modified or
    deleted.

    Response:
    {
        "result_id": 42,
        "html_evidence": "<div class='poc-evidence-card'>...</div>",
        "is_exploitable": true,
        "injection_type": "union_based",
        "target_url": "https://example.com/page",
        "vulnerable_parameter": "id"
    }
    """
    try:
        result = SQLInjectionResult.objects.select_related('task').get(
            pk=result_id, injection_type='union_based'
        )

        html = result.union_poc_html or ""

        # Generate dynamically if not pre-stored but data is available
        if not html and result.extracted_data:
            try:
                from .union_sql_injection import UnionSQLInjectionAttacker
                db_info = {}
                if result.database_version:
                    db_info['Database Version'] = result.database_version
                if result.current_database:
                    db_info['Current Database'] = result.current_database
                if result.current_user:
                    db_info['Database User'] = result.current_user
                extracted = result.extracted_data
                if isinstance(extracted, list) and extracted and isinstance(extracted[0], dict):
                    table_name = (
                        result.extracted_tables[0]
                        if isinstance(result.extracted_tables, list) and result.extracted_tables
                        else 'Unknown'
                    )
                    html = UnionSQLInjectionAttacker.generate_html_evidence_table(
                        extracted_data=extracted,
                        table_name=table_name,
                        db_info=db_info if db_info else None,
                    )
            except Exception as exc:
                logger.warning("Dynamic PoC HTML generation failed: %s", exc)

        return Response({
            'result_id': result_id,
            'html_evidence': html,
            'is_exploitable': result.is_exploitable,
            'injection_type': result.injection_type,
            'target_url': result.task.target_url,
            'vulnerable_parameter': result.vulnerable_parameter,
        })

    except SQLInjectionResult.DoesNotExist:
        return Response(
            {'error': 'Result not found or not a union-based finding'},
            status=status.HTTP_404_NOT_FOUND,
        )


@api_view(['POST'])
def api_generate_oob_payloads(request):
    """
    REST API endpoint for generating Out-of-Band SQL injection payloads.
    
    Request body:
    {
        "attacker_host": "attacker.com",  // Required
        "attacker_port": 80,               // Optional, default: 80
        "db_type": "mssql",                // Optional: mssql, oracle, mysql, or null for all
        "data_to_exfiltrate": "@@version"  // Optional, default: varies by DB
    }
    
    Response:
    {
        "mssql": [
            {
                "technique": "mssql_openrowset_http",
                "payload": "...",
                "description": "...",
                "requires_privileges": true,
                "privilege_level": "...",
                "listener_type": "http",
                "example_listener_setup": "..."
            },
            ...
        ],
        "oracle": [...],
        "mysql": [...]
    }
    """
    try:
        # Parse request parameters
        attacker_host = request.data.get('attacker_host')
        if not attacker_host:
            return Response({
                'error': 'attacker_host is required'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        attacker_port = request.data.get('attacker_port', 80)
        db_type_str = request.data.get('db_type', None)
        data_to_exfiltrate = request.data.get('data_to_exfiltrate', None)
        
        # Convert db_type string to enum
        db_type = None
        if db_type_str:
            try:
                db_type = OOBDatabaseType[db_type_str.upper()]
            except KeyError:
                return Response({
                    'error': f'Invalid db_type. Must be one of: mssql, oracle, mysql'
                }, status=status.HTTP_400_BAD_REQUEST)
        
        # Initialize payload generator
        generator = OOBPayloadGenerator(attacker_host, attacker_port)
        
        # Set default data to exfiltrate based on DB type if not provided
        if data_to_exfiltrate is None:
            data_to_exfiltrate = _get_default_data_to_exfiltrate(db_type)
        
        # Generate payloads
        all_payloads = generator.generate_all_payloads(db_type, data_to_exfiltrate)
        
        # Convert to serializable format
        response_data = {}
        for db, payloads in all_payloads.items():
            response_data[db] = [{
                'technique': payload.technique.value,
                'payload': payload.payload,
                'description': payload.description,
                'requires_privileges': payload.requires_privileges,
                'privilege_level': payload.privilege_level,
                'listener_type': payload.listener_type,
                'example_listener_setup': payload.example_listener_setup
            } for payload in payloads]
        
        return Response(response_data, status=status.HTTP_200_OK)
    
    except Exception as e:
        logger.exception("Error generating OOB payloads")
        return Response({
            'error': f'Failed to generate payloads: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
def api_oob_listener_guide(request):
    """
    REST API endpoint for getting listener setup guides.
    
    Query parameters:
    - listener_type: http, smb, dns, or ldap
    
    Response:
    {
        "listener_type": "http",
        "setup_guide": "..."
    }
    """
    try:
        listener_type = request.query_params.get('listener_type', 'http')
        
        if listener_type not in ['http', 'smb', 'dns', 'ldap']:
            return Response({
                'error': 'Invalid listener_type. Must be one of: http, smb, dns, ldap'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        generator = OOBPayloadGenerator()
        guide = generator.get_listener_setup_guide(listener_type)
        
        return Response({
            'listener_type': listener_type,
            'setup_guide': guide
        }, status=status.HTTP_200_OK)
    
    except Exception as e:
        logger.exception("Error retrieving listener guide")
        return Response({
            'error': f'Failed to retrieve guide: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


# ============================================================================
# Client-Side Scanning Views
# ============================================================================


def client_side_dashboard(request):
    """
    Dashboard view for client-side security scanning.
    """
    context = {
        'scan_types': [
            {'value': ScanType.BROWSER_AUTOMATION.value, 'label': 'Browser Automation (HTML5 Storage)'},
            {'value': ScanType.STATIC_JAVASCRIPT.value, 'label': 'Static JavaScript Analysis'},
            {'value': ScanType.HPP_DETECTION.value, 'label': 'HTTP Parameter Pollution'},
            {'value': ScanType.PRIVACY_ANALYSIS.value, 'label': 'Privacy & Storage Analysis'},
            {'value': ScanType.ALL.value, 'label': 'All Scans'},
        ]
    }
    
    return render(request, 'sql_attacker/client_side_dashboard.html', context)


@api_view(['POST'])
def api_client_side_scan(request):
    """
    REST API endpoint for running client-side security scans.
    
    POST data:
    {
        "scan_types": ["browser_automation", "static_javascript", ...],
        "target_url": "https://example.com",
        "javascript_code": "optional JS code string",
        "javascript_files": ["optional", "file", "paths"],
        "use_playwright": true,
        "headless": true,
        "timeout": 30000,
        "verify_ssl": true,
        "follow_redirects": true,
        "scan_flash_lso": false,
        "form_selector": "optional CSS selector",
        "test_params": {"optional": "params"}
    }
    
    Response:
    {
        "scan_id": "cs_20240101_120000",
        "status": "completed",
        "summary": {...},
        "findings": {...}
    }
    """
    try:
        data = request.data
        
        # Create scan configuration
        config = ScanConfiguration(
            scan_types=data.get('scan_types', [ScanType.ALL.value]),
            target_url=data.get('target_url'),
            javascript_code=data.get('javascript_code'),
            javascript_files=data.get('javascript_files'),
            use_playwright=data.get('use_playwright', True),
            headless=data.get('headless', True),
            timeout=data.get('timeout', 30000),
            verify_ssl=data.get('verify_ssl', True),
            follow_redirects=data.get('follow_redirects', True),
            scan_flash_lso=data.get('scan_flash_lso', False),
            form_selector=data.get('form_selector'),
            test_params=data.get('test_params')
        )
        
        # Execute scan
        orchestrator = ClientSideScanOrchestrator()
        results = orchestrator.scan(config)
        
        return Response(results.to_dict(), status=status.HTTP_200_OK)
    
    except Exception as e:
        logger.exception("Error during client-side scan")
        return Response({
            'error': f'Scan failed: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['POST'])
def api_client_side_export(request):
    """
    REST API endpoint for exporting client-side scan results.
    
    POST data:
    {
        "scan_results": {...},  # Full scan results object
        "format": "json" or "html",
        "output_file": "optional file path"
    }
    
    Response:
    {
        "file_path": "/path/to/exported/file",
        "status": "success"
    }
    """
    try:
        data = request.data
        scan_results_data = data.get('scan_results')
        export_format = data.get('format', 'json')
        output_file = data.get('output_file')
        
        if not scan_results_data:
            return Response({
                'error': 'scan_results is required'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Reconstruct ScanResults object from data
        # For simplicity, we'll just save the data directly
        # In production, you'd reconstruct the full object
        
        if not output_file:
            # Generate temporary file
            if export_format == 'html':
                fd, output_file = tempfile.mkstemp(suffix='.html', prefix='client_scan_')
            else:
                fd, output_file = tempfile.mkstemp(suffix='.json', prefix='client_scan_')
            os.close(fd)
        
        if export_format == 'json':
            with open(output_file, 'w') as f:
                json.dump(scan_results_data, f, indent=2)
        elif export_format == 'html':
            # Generate HTML report
            # This is a simplified version - you'd use the orchestrator's method
            html = f"""
<!DOCTYPE html>
<html>
<head><title>Client-Side Scan Report</title></head>
<body>
    <h1>Client-Side Security Scan Report</h1>
    <pre>{json.dumps(scan_results_data, indent=2)}</pre>
</body>
</html>
"""
            with open(output_file, 'w') as f:
                f.write(html)
        else:
            return Response({
                'error': f'Invalid format: {export_format}'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        return Response({
            'file_path': output_file,
            'status': 'success'
        }, status=status.HTTP_200_OK)
    
    except Exception as e:
        logger.exception("Error exporting client-side scan results")
        return Response({
            'error': f'Export failed: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
def api_manipulator_tricks(request):
    """
    REST API endpoint returning available SQLi manipulation tricks and encodings.

    Used by the dashboard AJAX calls and the task-create payload preview.

    Response:
    {
        "tricks": [...],
        "encodings": {...},
        "payloads": [...]
    }
    """
    from .manipulator_integration import get_manipulator_context
    ctx = get_manipulator_context()
    return Response({
        'tricks': ctx['manipulator_tricks'],
        'encodings': ctx['manipulator_encodings'],
        'payloads': ctx['manipulator_payloads'],
    })


@api_view(['POST'])
def api_apply_manipulation(request):
    """
    REST API endpoint for live payload manipulation preview.

    POST data:
    {
        "payload": "' OR '1'='1",
        "encoding_names": ["url", "sql_comment"],
        "trick_ids": [1, 2]
    }

    Response:
    {
        "original": "' OR '1'='1",
        "variants": ["...manipulated..."]
    }
    """
    payload = request.data.get('payload', '')
    encoding_names = request.data.get('encoding_names', [])
    trick_ids = request.data.get('trick_ids', [])

    if not payload:
        return Response({'error': 'payload is required'}, status=status.HTTP_400_BAD_REQUEST)

    from .manipulator_integration import apply_manipulations_to_payload
    try:
        variants = apply_manipulations_to_payload(
            payload,
            encoding_names=encoding_names,
            trick_ids=[int(t) for t in trick_ids if str(t).isdigit()],
        )
        return Response({'original': payload, 'variants': variants})
    except Exception as exc:
        logger.error("api_apply_manipulation error: %s", exc, exc_info=True)
        return Response({'error': str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


# ---------------------------------------------------------------------------
# Progress API
# ---------------------------------------------------------------------------

@api_view(['GET'])
def api_task_progress(request, pk):
    """
    GET /api/tasks/<pk>/progress/
    Returns the current pipeline stage for a running Celery task.
    """
    task = get_object_or_404(SQLInjectionTask, pk=pk)
    data = {
        'task_id': task.id,
        'status': task.status,
        'current_stage': task.current_stage or '',
        'celery_task_id': task.celery_task_id or '',
    }

    # If we have a live Celery task ID, also fetch the Celery state
    if task.celery_task_id and task.celery_task_id != _EAGER_MODE_TASK_ID:
        try:
            from celery.result import AsyncResult
            ar = AsyncResult(task.celery_task_id)
            celery_state = ar.state
            celery_meta = ar.info if isinstance(ar.info, dict) else {}
            data['celery_state'] = celery_state
            data['celery_meta'] = celery_meta
        except Exception:
            pass

    return Response(data)


# ---------------------------------------------------------------------------
# Bug Tracker Views
# ---------------------------------------------------------------------------

def bug_tracker_dashboard(request):
    """
    Bugzilla-style bug tracker dashboard.
    GET /sql-attacker/bugs/
    """
    from .models import BugReport

    bugs = BugReport.objects.select_related('result', 'result__task').all()

    # Filters
    status_filter = request.GET.get('status')
    priority_filter = request.GET.get('priority')
    fp_filter = request.GET.get('fp')

    if status_filter:
        bugs = bugs.filter(status=status_filter)
    if priority_filter:
        bugs = bugs.filter(priority=priority_filter)
    if fp_filter == 'likely':
        bugs = bugs.exclude(false_positive_indicators__isnull=True)

    # Summary stats
    open_count = BugReport.objects.filter(status__in=['new', 'confirmed', 'in_progress']).count()
    confirmed_count = BugReport.objects.filter(status='confirmed').count()
    fp_count = BugReport.objects.filter(status='false_positive').count()
    resolved_count = BugReport.objects.filter(status='resolved').count()

    context = {
        'bugs': bugs[:100],
        'open_count': open_count,
        'confirmed_count': confirmed_count,
        'fp_count': fp_count,
        'resolved_count': resolved_count,
        'status_choices': BugReport.STATUS_CHOICES,
        'priority_choices': BugReport.PRIORITY_CHOICES,
        'current_status': status_filter or '',
        'current_priority': priority_filter or '',
    }
    return render(request, 'sql_attacker/bug_tracker.html', context)


def bug_detail(request, bug_id):
    """
    Individual bug detail / triage view.
    GET /sql-attacker/bugs/<bug_id>/
    """
    from .models import BugReport, BountyImpactReport
    bug = get_object_or_404(BugReport, bug_id=bug_id)
    impact_report = getattr(bug, 'impact_report', None)
    context = {
        'bug': bug,
        'result': bug.result,
        'impact_report': impact_report,
        'status_choices': BugReport.STATUS_CHOICES,
        'priority_choices': BugReport.PRIORITY_CHOICES,
    }
    return render(request, 'sql_attacker/bug_detail.html', context)


def bug_triage(request, bug_id):
    """
    POST /sql-attacker/bugs/<bug_id>/triage/
    Change status, add notes, mark as FP, etc.
    """
    from .models import BugReport
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    bug = get_object_or_404(BugReport, bug_id=bug_id)
    data = request.POST

    new_status = data.get('status')
    if new_status and new_status in dict(BugReport.STATUS_CHOICES):
        bug.status = new_status

    new_priority = data.get('priority')
    if new_priority and new_priority in dict(BugReport.PRIORITY_CHOICES):
        bug.priority = new_priority

    notes = data.get('triage_notes')
    if notes is not None:
        bug.triage_notes = notes

    fp_reason = data.get('false_positive_reason')
    if fp_reason is not None:
        bug.false_positive_reason = fp_reason

    assignee = data.get('assignee')
    if assignee is not None:
        bug.assignee = assignee

    resolution = data.get('resolution')
    if resolution is not None:
        bug.resolution = resolution

    bug.save()
    return redirect('sql_attacker:bug_detail', bug_id=bug.bug_id)


# Bug Tracker REST API

@api_view(['GET'])
def api_bugs(request):
    """GET /sql-attacker/api/bugs/ – list all bug reports."""
    from .models import BugReport
    status_filter = request.GET.get('status')
    priority_filter = request.GET.get('priority')
    qs = BugReport.objects.select_related('result').all()
    if status_filter:
        qs = qs.filter(status=status_filter)
    if priority_filter:
        qs = qs.filter(priority=priority_filter)
    data = [
        {
            'bug_id': b.bug_id,
            'title': b.title,
            'status': b.status,
            'priority': b.priority,
            'assignee': b.assignee,
            'fp_score': b.fp_score,
            'likely_false_positive': b.is_likely_false_positive,
            'bounty_status': b.bounty_status,
            'created_at': b.created_at.isoformat(),
            'result_id': b.result_id,
        }
        for b in qs[:100]
    ]
    return Response(data)


@api_view(['GET', 'PATCH'])
def api_bug_detail(request, bug_id):
    """GET/PATCH /sql-attacker/api/bugs/<bug_id>/"""
    from .models import BugReport
    bug = get_object_or_404(BugReport, bug_id=bug_id)
    if request.method == 'PATCH':
        for field in ('status', 'priority', 'assignee', 'triage_notes',
                      'false_positive_reason', 'resolution'):
            if field in request.data:
                setattr(bug, field, request.data[field])
        bug.save()
    return Response({
        'bug_id': bug.bug_id,
        'title': bug.title,
        'status': bug.status,
        'priority': bug.priority,
        'assignee': bug.assignee,
        'triage_notes': bug.triage_notes,
        'false_positive_reason': bug.false_positive_reason,
        'false_positive_indicators': bug.false_positive_indicators,
        'resolution': bug.resolution,
        'fp_score': bug.fp_score,
        'likely_false_positive': bug.is_likely_false_positive,
        'bounty_status': bug.bounty_status,
        'bounty_amount': str(bug.bounty_amount) if bug.bounty_amount else None,
        'bounty_platform': bug.bounty_platform,
        'bounty_submission_url': bug.bounty_submission_url,
        'created_at': bug.created_at.isoformat(),
        'updated_at': bug.updated_at.isoformat(),
        'result_id': bug.result_id,
    })


@api_view(['POST'])
def api_bug_triage(request, bug_id):
    """POST /sql-attacker/api/bugs/<bug_id>/triage/"""
    from .models import BugReport
    bug = get_object_or_404(BugReport, bug_id=bug_id)
    for field in ('status', 'priority', 'assignee', 'triage_notes',
                  'false_positive_reason', 'resolution'):
        if field in request.data:
            val = request.data[field]
            if field == 'status' and val not in dict(BugReport.STATUS_CHOICES):
                return Response({'error': f'Invalid status: {val}'}, status=status.HTTP_400_BAD_REQUEST)
            if field == 'priority' and val not in dict(BugReport.PRIORITY_CHOICES):
                return Response({'error': f'Invalid priority: {val}'}, status=status.HTTP_400_BAD_REQUEST)
            setattr(bug, field, val)
    bug.save()
    return Response({'bug_id': bug.bug_id, 'status': bug.status, 'priority': bug.priority})


# ---------------------------------------------------------------------------
# Bounty Dashboard Views
# ---------------------------------------------------------------------------

def bounty_dashboard(request):
    """
    Bounty-focused impact dashboard.
    GET /sql-attacker/bounty/
    """
    from .models import BugReport, BountyImpactReport

    eligible_bugs = (
        BugReport.objects
        .select_related('result', 'result__task')
        .filter(status__in=['confirmed', 'new', 'in_progress'])
        .exclude(status='false_positive')
    )

    # Summary stats
    total_eligible = eligible_bugs.count()
    submitted_count = BugReport.objects.filter(bounty_status='submitted').count()
    accepted_count = BugReport.objects.filter(bounty_status='accepted').count()
    paid_count = BugReport.objects.filter(bounty_status='paid').count()

    context = {
        'bugs': eligible_bugs[:50],
        'total_eligible': total_eligible,
        'submitted_count': submitted_count,
        'accepted_count': accepted_count,
        'paid_count': paid_count,
    }
    return render(request, 'sql_attacker/bounty_report.html', context)


@api_view(['POST'])
def api_generate_impact_report(request, bug_id):
    """
    POST /sql-attacker/api/bugs/<bug_id>/impact-report/
    Create or refresh the BountyImpactReport for a BugReport.
    """
    from .models import BugReport, BountyImpactReport
    from .bounty_generator import BountyReportGenerator

    bug = get_object_or_404(BugReport, bug_id=bug_id)
    platform = request.data.get('platform', 'hackerone')

    generator = BountyReportGenerator(bug, bug.result, platform=platform)
    report_data = generator.generate()

    impact_report, created = BountyImpactReport.objects.update_or_create(
        bug_report=bug,
        defaults=report_data,
    )

    return Response({
        'bug_id': bug_id,
        'created': created,
        'cvss_score': impact_report.cvss_score,
        'cvss_vector': impact_report.cvss_vector,
        'cwe_id': impact_report.cwe_id,
        'estimated_bounty_range': impact_report.estimated_bounty_range,
        'ready_to_submit_report': impact_report.ready_to_submit_report,
    }, status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


@api_view(['GET'])
def api_export_bounty_report(request, bug_id):
    """
    GET /sql-attacker/api/bugs/<bug_id>/export-report/
    Export the ready-to-submit report as plain text or markdown.
    """
    from .models import BugReport, BountyImpactReport
    from .bounty_generator import BountyReportGenerator

    bug = get_object_or_404(BugReport, bug_id=bug_id)
    fmt = request.GET.get('format', 'markdown')

    try:
        impact_report = bug.impact_report
        report_text = impact_report.ready_to_submit_report
    except BountyImpactReport.DoesNotExist:
        platform = request.GET.get('platform', 'hackerone')
        generator = BountyReportGenerator(bug, bug.result, platform=platform)
        report_data = generator.generate()
        report_text = report_data['ready_to_submit_report']

    if fmt == 'text':
        import re
        report_text = re.sub(r'\*\*(.+?)\*\*', r'\1', report_text)
        report_text = re.sub(r'#+\s', '', report_text)

    content_type = 'text/plain; charset=utf-8'
    filename = f"bug-report-{bug_id}.{'md' if fmt == 'markdown' else 'txt'}"
    response_obj = HttpResponse(report_text, content_type=content_type)
    response_obj['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response_obj
