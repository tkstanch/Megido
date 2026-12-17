from django.shortcuts import render
from django.db import close_old_connections, connections
from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.utils import timezone
from .models import (
    SpiderTarget, SpiderSession, DiscoveredURL,
    HiddenContent, BruteForceAttempt, InferredContent,
    ToolScanResult, ParameterDiscoveryAttempt,
    DiscoveredParameter, ParameterBruteForce
)
from .stealth import create_stealth_session
import atexit
import requests
from requests.exceptions import Timeout, ConnectionError, RequestException, SSLError
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlunparse
import re
import os
import json
from collections import deque
import time
import logging
import concurrent.futures

# Configure logger for spider module
logger = logging.getLogger(__name__)
SPIDER_WORKER_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4,
    thread_name_prefix='spider-session',
)
atexit.register(lambda: SPIDER_WORKER_EXECUTOR.shutdown(wait=False))

# Preset configurations for scan profiles
SCAN_PRESETS = {
    'quick': {
        'max_depth': 2,
        'max_crawl_urls': 200,
        'use_dirbuster': False,
        'use_nikto': False,
        'use_wikto': False,
        'enable_brute_force': False,
        'enable_inference': False,
        'enable_parameter_discovery': False,
        'enable_stealth_mode': False,
        'use_random_user_agents': True,
        'stealth_delay_min': 0.1,
        'stealth_delay_max': 0.3,
        'enable_adaptive_stealth': False,
        'request_timeout': 10,
        'max_retries': 1,
        'max_parameter_tests': 100,
        'max_duration': 300,
    },
    'standard': {
        'max_depth': 3,
        'max_crawl_urls': 500,
        'use_dirbuster': True,
        'use_nikto': True,
        'use_wikto': True,
        'enable_brute_force': True,
        'enable_inference': True,
        'enable_parameter_discovery': True,
        'enable_stealth_mode': True,
        'use_random_user_agents': True,
        'stealth_delay_min': 1.0,
        'stealth_delay_max': 3.0,
        'enable_adaptive_stealth': True,
        'request_timeout': 20,
        'max_retries': 2,
        'max_parameter_tests': 100,
        'max_duration': 3600,
    },
    'aggressive': {
        'max_depth': 3,
        'max_crawl_urls': 500,
        'use_dirbuster': True,
        'use_nikto': True,
        'use_wikto': True,
        'enable_brute_force': True,
        'enable_inference': True,
        'enable_parameter_discovery': True,
        'enable_stealth_mode': False,
        'use_random_user_agents': True,
        'stealth_delay_min': 0.1,
        'stealth_delay_max': 0.3,
        'enable_adaptive_stealth': False,
        'request_timeout': 10,
        'max_retries': 1,
        'max_parameter_tests': 100,
        'max_duration': 900,
    },
}


def make_request_with_retry(stealth_session, url, max_retries=3, timeout=30, method='GET', **kwargs):
    """
    Make HTTP request with retry logic and exponential backoff
    
    Args:
        stealth_session: StealthSession instance
        url: URL to request
        max_retries: Maximum retry attempts
        timeout: Request timeout in seconds
        method: HTTP method (GET, POST, OPTIONS, TRACE, etc.)
        **kwargs: Additional arguments for requests
    
    Returns:
        Response object or None if all retries failed
    """
    logger.debug(f"Making {method} request to {url} (max_retries={max_retries}, timeout={timeout})")
    
    for attempt in range(max_retries + 1):
        try:
            if method.upper() == 'GET':
                response = stealth_session.get(url, timeout=timeout, **kwargs)
            elif method.upper() == 'POST':
                response = stealth_session.post(url, timeout=timeout, **kwargs)
            elif method.upper() == 'OPTIONS':
                response = stealth_session.options(url, timeout=timeout, **kwargs)
            else:
                # For other methods (TRACE, PUT, DELETE, etc.)
                response = stealth_session.request(method, url, timeout=timeout, **kwargs)
            
            logger.debug(f"Request successful: {url} - Status: {response.status_code}")
            return response
            
        except SSLError as e:
            # SSL/TLS errors - typically not recoverable
            error_msg = f"SSL error for {url}: {str(e)}"
            logger.error(error_msg)
            return None
            
        except Timeout as e:
            if attempt < max_retries:
                # Exponential backoff: 1s, 2s, 4s
                backoff_delay = 2 ** attempt
                logger.warning(f"Request timeout (attempt {attempt + 1}/{max_retries + 1}), retrying in {backoff_delay}s: {url} - {e}")
                time.sleep(backoff_delay)
            else:
                logger.error(f"Request timed out after {max_retries + 1} attempts: {url} - {e}")
                return None
                
        except ConnectionError as e:
            if attempt < max_retries:
                # Exponential backoff: 1s, 2s, 4s
                backoff_delay = 2 ** attempt
                logger.warning(f"Connection error (attempt {attempt + 1}/{max_retries + 1}), retrying in {backoff_delay}s: {url} - {e}")
                time.sleep(backoff_delay)
            else:
                logger.error(f"Connection failed after {max_retries + 1} attempts: {url} - {e}")
                return None
                
        except RequestException as e:
            # Non-recoverable error, don't retry
            error_msg = f"Non-recoverable request error for {url}: {str(e)}"
            logger.error(error_msg)
            return None
    
    return None


def index(request):
    """Spider dashboard view"""
    return render(request, 'spider/dashboard.html')


@api_view(['GET', 'POST'])
def spider_targets(request):
    """List or create spider targets"""
    if request.method == 'GET':
        targets = SpiderTarget.objects.all()[:50]
        data = [{
            'id': target.id,
            'name': target.name,
            'url': target.url,
            'scan_profile': target.scan_profile,
            'max_depth': target.max_depth,
            'max_crawl_urls': target.max_crawl_urls,
            'use_dirbuster': target.use_dirbuster,
            'use_nikto': target.use_nikto,
            'use_wikto': target.use_wikto,
            'enable_brute_force': target.enable_brute_force,
            'enable_inference': target.enable_inference,
            'enable_parameter_discovery': target.enable_parameter_discovery,
            'enable_stealth_mode': target.enable_stealth_mode,
            'use_random_user_agents': target.use_random_user_agents,
            'stealth_delay_min': target.stealth_delay_min,
            'stealth_delay_max': target.stealth_delay_max,
            'enable_adaptive_stealth': target.enable_adaptive_stealth,
            'request_timeout': target.request_timeout,
            'max_retries': target.max_retries,
            'max_parameter_tests': target.max_parameter_tests,
            'created_at': target.created_at.isoformat(),
        } for target in targets]
        return Response(data)
    
    elif request.method == 'POST':
        url = request.data.get('url')
        if not url:
            return Response({'error': 'URL is required'}, status=400)

        # Determine scan profile and apply preset values
        scan_profile = request.data.get('scan_profile', 'custom')
        preset = SCAN_PRESETS.get(scan_profile, {})

        def _get(field, default):
            """Return preset value for non-custom profiles, otherwise use request data."""
            if scan_profile in SCAN_PRESETS:
                return preset.get(field, request.data.get(field, default))
            return request.data.get(field, default)

        target, created = SpiderTarget.objects.get_or_create(
            url=url,
            defaults={
                'name': request.data.get('name', ''),
                'description': request.data.get('description', ''),
                'scan_profile': scan_profile,
                'max_depth': _get('max_depth', 3),
                'max_crawl_urls': _get('max_crawl_urls', 500),
                'follow_external_links': request.data.get('follow_external_links', False),
                'use_dirbuster': _get('use_dirbuster', True),
                'use_nikto': _get('use_nikto', True),
                'use_wikto': _get('use_wikto', True),
                'enable_brute_force': _get('enable_brute_force', True),
                'enable_inference': _get('enable_inference', True),
                'enable_parameter_discovery': _get('enable_parameter_discovery', True),
                'enable_stealth_mode': _get('enable_stealth_mode', True),
                'use_random_user_agents': _get('use_random_user_agents', True),
                'stealth_delay_min': _get('stealth_delay_min', 1.0),
                'stealth_delay_max': _get('stealth_delay_max', 3.0),
                'enable_adaptive_stealth': _get('enable_adaptive_stealth', True),
                'request_timeout': _get('request_timeout', 30),
                'max_retries': _get('max_retries', 3),
                'max_parameter_tests': _get('max_parameter_tests', 100),
                'max_duration': _get('max_duration', 3600),
            }
        )

        if created:
            return Response({
                'id': target.id,
                'message': 'Target created',
                'created': True
            }, status=201)
        else:
            target.name = request.data.get('name', target.name)
            target.scan_profile = scan_profile
            target.max_depth = _get('max_depth', target.max_depth)
            target.max_crawl_urls = _get('max_crawl_urls', target.max_crawl_urls)
            target.use_dirbuster = _get('use_dirbuster', target.use_dirbuster)
            target.use_nikto = _get('use_nikto', target.use_nikto)
            target.use_wikto = _get('use_wikto', target.use_wikto)
            target.enable_brute_force = _get('enable_brute_force', target.enable_brute_force)
            target.enable_inference = _get('enable_inference', target.enable_inference)
            target.enable_parameter_discovery = _get('enable_parameter_discovery', target.enable_parameter_discovery)
            target.enable_stealth_mode = _get('enable_stealth_mode', target.enable_stealth_mode)
            target.request_timeout = _get('request_timeout', target.request_timeout)
            target.max_retries = _get('max_retries', target.max_retries)
            target.save()
            return Response({
                'id': target.id,
                'message': 'Target updated with new scan settings',
                'created': False,
                'updated': True
            }, status=200)


@api_view(['POST'])
def start_spider(request, target_id):
    """Start a spider session on a target"""
    logger.info(f"Starting spider session for target_id={target_id}")
    
    try:
        target = SpiderTarget.objects.get(id=target_id)
        session = SpiderSession.objects.create(
            target=target,
            status='running',
            current_phase='starting',
        )
        logger.info(f"Created spider session {session.id} for target {target.url}")

        try:
            SPIDER_WORKER_EXECUTOR.submit(run_spider_session_worker, session.id)

            return Response({
                'id': session.id,
                'message': 'Spider session started',
                'status': session.status,
                'current_phase': session.current_phase,
                'urls_discovered': session.urls_discovered,
                'hidden_content_found': session.hidden_content_found,
            }, status=202)

        except Exception as e:
            error_category, error_message = categorize_spider_error(e)
            logger.error(f"Spider session {session.id} failed with {error_category}: {error_message}", 
                        exc_info=True)

            session.status = 'failed'
            session.current_phase = 'failed'
            session.error_message = f"[{error_category}] {error_message}"
            session.completed_at = timezone.now()

            try:
                session.save()
            except Exception as save_error:
                logger.error(f"Failed to save error status for session {session.id}: {save_error}")

            return Response({
                'error': error_message,
                'error_category': error_category,
                'session_id': session.id,
                'message': 'Spider session failed. Check error_message for details.'
            }, status=500)
            
    except SpiderTarget.DoesNotExist:
        logger.warning(f"Target with id={target_id} not found")
        return Response({'error': 'Target not found'}, status=404)
    except Exception as e:
        logger.error(f"Unexpected error starting spider for target_id={target_id}: {e}", exc_info=True)
        return Response({
            'error': str(e),
            'error_category': 'unexpected_error',
            'message': 'An unexpected error occurred'
        }, status=500)


def categorize_spider_error(error):
    """Map an exception to a stable spider error category."""
    error_message = str(error)
    error_message_lower = error_message.lower()

    if "ssl" in error_message_lower:
        return "ssl_error", error_message
    if "connection" in error_message_lower:
        return "connection_error", error_message
    if "timeout" in error_message_lower:
        return "timeout_error", error_message
    if "database" in error_message_lower or "integrity" in error_message_lower:
        return "database_error", error_message
    return "unknown_error", error_message


def update_spider_session_statistics(session):
    """Refresh aggregate counters from discovered spider artifacts."""
    session.urls_discovered = session.discovered_urls.count()
    session.hidden_content_found = session.hidden_content.count()
    session.inference_results = session.inferred_content.count()
    session.parameters_discovered = session.discovered_parameters.count()


def run_spider_session_worker(session_id):
    """Run a spider session in a background thread and persist final state."""
    close_old_connections()

    try:
        connections['default'].ensure_connection()
    except Exception as connection_error:
        logger.error(
            f"Spider session {session_id} worker could not establish a database connection: "
            f"{connection_error}",
            exc_info=True,
        )
        connections.close_all()
        return

    try:
        session = SpiderSession.objects.select_related('target').get(id=session_id)
    except SpiderSession.DoesNotExist:
        logger.error(f"Spider session {session_id} no longer exists; background worker exiting")
        connections.close_all()
        return

    target = session.target
    logger.info(f"Background spider worker starting for session {session.id} ({target.url})")

    try:
        run_spider_session(session, target)
        update_spider_session_statistics(session)
        session.status = 'completed'
        session.current_phase = 'completed'
        session.completed_at = timezone.now()
        session.save()

        logger.info(
            f"Spider session {session.id} completed successfully in background. "
            f"URLs discovered: {session.urls_discovered}, "
            f"Hidden content: {session.hidden_content_found}"
        )
    except Exception as error:
        error_category, error_message = categorize_spider_error(error)
        logger.error(
            f"Spider session {session.id} failed with {error_category}: {error_message}",
            exc_info=True,
        )

        update_spider_session_statistics(session)
        session.status = 'failed'
        session.current_phase = 'failed'
        session.error_message = f"[{error_category}] {error_message}"
        session.completed_at = timezone.now()
        session.save()
    finally:
        connections.close_all()


def run_spider_session(session, target):
    """Main spider logic - orchestrates all discovery methods"""
    logger.info(f"Running spider session {session.id} for target {target.url}")
    verify_ssl = os.environ.get('MEGIDO_VERIFY_SSL', 'False') == 'True'

    # Record start time for global timeout enforcement
    session_start = time.monotonic()
    max_duration = getattr(target, 'max_duration', 3600)  # seconds; 0 = no limit

    def _deadline_exceeded():
        """Return True when the global session deadline has been reached."""
        if not max_duration:
            return False
        return (time.monotonic() - session_start) >= max_duration

    def _set_phase(phase_name):
        """Persist the current phase on the session row."""
        try:
            session.current_phase = phase_name
            session.save(update_fields=['current_phase'])
        except Exception as phase_err:
            logger.warning(f"Could not update current_phase to '{phase_name}': {phase_err}")

    # Create stealth session
    stealth_session = create_stealth_session(target, verify_ssl)
    logger.debug(f"Created stealth session for {target.url} (SSL verification: {verify_ssl})")

    try:
        # Phase 1: Web Crawling (must run first — discovers URLs used by later phases)
        logger.info(f"Phase 1: Starting web crawling for session {session.id}")
        _set_phase('crawling')
        crawl_result = crawl_website(session, target, stealth_session) or {}
        if crawl_result.get('discovered', 0) == 0 and crawl_result.get('failed', 0) > 0:
            raise RuntimeError(f"Target unreachable: {target.url} - all {crawl_result['failed']} crawl request(s) failed, 0 URLs discovered. Check URL, DNS, and connectivity.")

        if _deadline_exceeded():
            logger.warning(
                f"Spider session {session.id} hit global timeout after Phase 1 "
                f"({time.monotonic() - session_start:.0f}s / {max_duration}s) — "
                f"saving partial results"
            )
            _set_phase('completed')
            return

        # Phases 2–7: Run concurrently since they are independent of each other
        phase_tasks = []
        if target.use_dirbuster:
            phase_tasks.append(('Phase 2 (DirBuster)', run_dirbuster_discovery, (session, target, stealth_session)))
        if target.use_nikto:
            phase_tasks.append(('Phase 3 (Nikto)', run_nikto_scan, (session, target, stealth_session)))
        if target.use_wikto:
            phase_tasks.append(('Phase 4 (Wikto)', run_wikto_scan, (session, target, stealth_session)))
        if target.enable_brute_force:
            phase_tasks.append(('Phase 5 (Brute Force)', brute_force_paths, (session, target, stealth_session)))
        if target.enable_inference:
            phase_tasks.append(('Phase 6 (Inference)', infer_content, (session, target, stealth_session)))
        if target.enable_parameter_discovery:
            phase_tasks.append(('Phase 7 (Parameter Discovery)', discover_hidden_parameters, (session, target, stealth_session, verify_ssl)))

        if phase_tasks:
            logger.info(f"Running {len(phase_tasks)} phases concurrently for session {session.id}")
            completed_phases = 0
            total_phase_count = len(phase_tasks)
            _set_phase(f'post_crawl_scans (0/{total_phase_count})')
            elapsed_so_far = time.monotonic() - session_start
            remaining_seconds = max(0.0, max_duration - elapsed_so_far) if max_duration else None
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(phase_tasks), 6)) as executor:
                future_to_phase = {
                    executor.submit(fn, *args): name
                    for name, fn, args in phase_tasks
                }
                for future in concurrent.futures.as_completed(
                    future_to_phase,
                    timeout=remaining_seconds,
                ):
                    phase_name = future_to_phase[future]
                    try:
                        future.result()
                        logger.info(f"{phase_name} completed for session {session.id}")
                    except Exception as exc:
                        logger.error(f"{phase_name} failed for session {session.id}: {exc}", exc_info=True)
                    finally:
                        completed_phases += 1
                        _set_phase(f'post_crawl_scans ({completed_phases}/{total_phase_count})')

        update_spider_session_statistics(session)
        _set_phase('completed')
        session.save()

        logger.info(f"Spider session {session.id} phases completed successfully")

    except concurrent.futures.TimeoutError:
        # Global deadline hit while waiting for concurrent phases — save partial results
        elapsed = time.monotonic() - session_start
        logger.warning(
            f"Spider session {session.id} global timeout reached after {elapsed:.0f}s "
            f"(limit {max_duration}s) — saving partial results"
        )
        update_spider_session_statistics(session)
        session.error_message = (
            f"Session time-limited after {elapsed:.0f}s "
            f"(max_duration={max_duration}s). Partial results saved."
        )
        _set_phase('completed')
        session.save()

    finally:
        # Always close stealth session, even if exceptions occur
        try:
            logger.debug(f"Closing stealth session for session {session.id}")
            stealth_session.close()
            logger.debug(f"Stealth session closed successfully for session {session.id}")
        except Exception as close_error:
            # Log but don't raise - cleanup errors shouldn't fail the request
            logger.warning(f"Error closing stealth session for session {session.id}: {close_error}")


def crawl_website(session, target, stealth_session):
    """Crawl website starting from target URL"""
    logger.info(f"Starting crawl for session {session.id}, target: {target.url}, max_depth: {target.max_depth}")
    normalized_target_url = normalize_crawl_url(target.url)
    visited = set()
    queued_urls = {normalized_target_url}
    to_visit = deque([(normalized_target_url, 0)])  # (url, depth)
    base_domain = urlparse(target.url).netloc
    
    urls_processed = 0
    urls_failed = 0

    while to_visit and len(visited) < target.max_crawl_urls:  # Limit controlled by target.max_crawl_urls
        current_url, depth = to_visit.popleft()
        queued_urls.discard(current_url)
        
        if current_url in visited or depth > target.max_depth:
            continue
        
        visited.add(current_url)
        urls_processed += 1
        if urls_processed % 10 == 0:
            try:
                session.urls_crawled = len(visited)
                session.urls_discovered = session.discovered_urls.count()
                session.save(update_fields=['urls_crawled', 'urls_discovered'])
            except Exception:
                pass
        
        try:
            response = make_request_with_retry(
                stealth_session, 
                current_url, 
                max_retries=target.max_retries,
                timeout=target.request_timeout,
                allow_redirects=True
            )
            
            if response is None:
                # Request failed after all retries
                urls_failed += 1
                logger.debug(f"Failed to crawl {current_url} after retries")
                continue
            
            # Record discovered URL
            discovered, created = DiscoveredURL.objects.get_or_create(
                session=session,
                url=current_url,
                defaults={
                    'discovery_method': 'crawl',
                    'depth': depth,
                    'status_code': response.status_code,
                    'response_time': response.elapsed.total_seconds(),
                    'content_type': response.headers.get('Content-Type', ''),
                    'content_length': len(response.content),
                }
            )
            
            # Parse HTML and find links
            if 'text/html' in response.headers.get('Content-Type', ''):
                soup = BeautifulSoup(response.content, 'html.parser')
                
                # Get page title
                if created and soup.title:
                    discovered.title = soup.title.string[:500] if soup.title.string else ''
                    discovered.save()
                
                # Extract all links
                for link in soup.find_all(['a', 'link'], href=True):
                    href = link['href']
                    absolute_url = urljoin(current_url, href)
                    parsed = urlparse(absolute_url)
                    
                    # Check if we should follow this link
                    if not target.follow_external_links and parsed.netloc != base_domain:
                        continue

                    enqueue_crawl_url(absolute_url, depth + 1, queued_urls, to_visit, visited)
                
                # Look for forms, scripts, images that might reveal hidden content
                for tag in soup.find_all(['form', 'script', 'img', 'iframe']):
                    for attr in ['action', 'src', 'data-src']:
                        if tag.get(attr):
                            absolute_url = urljoin(current_url, tag[attr])
                            enqueue_crawl_url(absolute_url, depth + 1, queued_urls, to_visit, visited)
        
        except Exception as e:
            urls_failed += 1
            logger.warning(f"Error crawling {current_url}: {e}")
            continue
    
    session.urls_crawled = len(visited)
    session.urls_discovered = session.discovered_urls.count()
    session.save(update_fields=['urls_crawled', 'urls_discovered'])
    logger.info(f"Crawl complete for session {session.id}: "
               f"{urls_processed} URLs processed, {urls_failed} failed, {len(visited)} visited")
    return {'processed': urls_processed, 'failed': urls_failed, 'visited': len(visited), 'discovered': session.urls_discovered}


def normalize_crawl_url(candidate_url):
    """Normalize a crawl URL by stripping fragments while keeping query semantics."""
    parsed = urlparse(candidate_url)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, ''))


def enqueue_crawl_url(candidate_url, depth, queued, to_visit, visited):
    """Queue a normalized crawl URL once, avoiding redundant work."""
    clean_url = normalize_crawl_url(candidate_url)

    if not clean_url.startswith(('http://', 'https://')):
        return
    if clean_url in visited or clean_url in queued:
        return

    queued.add(clean_url)
    to_visit.append((clean_url, depth))


def run_dirbuster_discovery(session, target, stealth_session):
    """Simulate DirBuster-style directory/file discovery"""
    logger.info(f"Starting DirBuster discovery for session {session.id}")
    tool_result = ToolScanResult.objects.create(
        session=session,
        tool_name='dirbuster',
        status='running'
    )
    
    # Common directories and files to check
    common_paths = [
        # Directories
        'admin', 'administrator', 'login', 'wp-admin', 'phpmyadmin',
        'backup', 'backups', 'old', 'test', 'temp', 'tmp',
        'uploads', 'images', 'files', 'download', 'downloads',
        'api', 'rest', 'v1', 'v2', 'graphql',
        'config', 'conf', 'configuration',
        'includes', 'inc', 'lib', 'libs', 'vendor',
        'static', 'assets', 'css', 'js', 'scripts',
        'cgi-bin', 'bin', 'src', 'source',
        # Common files
        'robots.txt', 'sitemap.xml', 'security.txt', '.well-known',
        'readme', 'README', 'README.md', 'README.txt',
        'changelog', 'CHANGELOG', 'CHANGELOG.md',
        'license', 'LICENSE', 'LICENSE.txt',
        '.git', '.svn', '.env', '.htaccess', 'web.config',
        'package.json', 'composer.json', 'Gemfile',
        'phpinfo.php', 'info.php', 'test.php',
        'backup.sql', 'backup.zip', 'backup.tar.gz',
        'config.php', 'settings.php', 'database.php',
        'wp-config.php', 'configuration.php',
    ]
    
    findings = []
    failed_requests = 0
    consecutive_failures = 0
    EARLY_TERMINATION_LIMIT = 10  # stop after this many consecutive non-2xx/3xx responses
    parsed_url = urlparse(target.url)
    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
    
    for path in common_paths:
        test_url = f"{base_url}/{path}"
        
        try:
            response = make_request_with_retry(
                stealth_session, 
                test_url, 
                max_retries=target.max_retries,
                timeout=target.request_timeout,
                allow_redirects=False
            )
            
            if response is None:
                # Request failed after all retries
                failed_requests += 1
                consecutive_failures += 1
                if consecutive_failures >= EARLY_TERMINATION_LIMIT:
                    logger.info(
                        f"DirBuster early termination for session {session.id}: "
                        f"{consecutive_failures} consecutive failures"
                    )
                    break
                continue
            
            # Record if found (200-399 status codes)
            if 200 <= response.status_code < 400:
                consecutive_failures = 0
                DiscoveredURL.objects.get_or_create(
                    session=session,
                    url=test_url,
                    defaults={
                        'discovery_method': 'dirbuster',
                        'status_code': response.status_code,
                        'response_time': response.elapsed.total_seconds(),
                        'content_type': response.headers.get('Content-Type', ''),
                        'is_hidden': True,
                        'is_interesting': True,
                    }
                )
                
                # Determine content type
                content_type = 'other'
                if path.endswith(('.sql', '.zip', '.tar.gz', '.bak')):
                    content_type = 'backup'
                elif 'config' in path.lower() or path in ['.env', 'web.config', '.htaccess']:
                    content_type = 'config'
                elif 'admin' in path.lower():
                    content_type = 'admin_panel'
                elif path in ['test.php', 'phpinfo.php', 'info.php']:
                    content_type = 'test_file'
                elif response.status_code == 301 or not path.split('.')[-1] in ['php', 'html', 'txt']:
                    content_type = 'directory'
                else:
                    content_type = 'file'
                
                # Determine risk level
                risk_level = 'info'
                if content_type in ['backup', 'config', 'test_file']:
                    risk_level = 'high'
                elif content_type == 'admin_panel':
                    risk_level = 'medium'
                
                HiddenContent.objects.create(
                    session=session,
                    url=test_url,
                    content_type=content_type,
                    discovery_method='dirbuster',
                    status_code=response.status_code,
                    risk_level=risk_level,
                    content_sample=response.text[:500] if response.text else ''
                )
                
                findings.append({'url': test_url, 'status': response.status_code})
                logger.debug(f"DirBuster found: {test_url} (status: {response.status_code})")
            else:
                consecutive_failures += 1
                if consecutive_failures >= EARLY_TERMINATION_LIMIT:
                    logger.info(
                        f"DirBuster early termination for session {session.id}: "
                        f"{consecutive_failures} consecutive non-success responses"
                    )
                    break
        
        except Exception as e:
            failed_requests += 1
            consecutive_failures += 1
            logger.debug(f"DirBuster error testing {test_url}: {e}")
            if consecutive_failures >= EARLY_TERMINATION_LIMIT:
                logger.info(
                    f"DirBuster early termination for session {session.id}: "
                    f"{consecutive_failures} consecutive failures"
                )
                break
            continue
    
    tool_result.status = 'completed'
    tool_result.completed_at = timezone.now()
    tool_result.findings_count = len(findings)
    tool_result.parsed_results = findings
    tool_result.save()
    
    logger.info(f"DirBuster discovery complete for session {session.id}: "
               f"{len(findings)} findings, {failed_requests} failed requests")


def run_nikto_scan(session, target, stealth_session):
    """Simulate Nikto-style vulnerability scanning"""
    logger.info(f"Starting Nikto scan for session {session.id}")
    tool_result = ToolScanResult.objects.create(
        session=session,
        tool_name='nikto',
        status='running'
    )
    
    findings = []
    failed_checks = 0
    
    # Nikto-style checks
    nikto_checks = [
        # Check for server information disclosure
        {'path': '/', 'header': 'Server', 'description': 'Server version disclosure'},
        {'path': '/', 'header': 'X-Powered-By', 'description': 'Technology disclosure'},
        
        # Check for common vulnerable files
        {'path': '/phpinfo.php', 'description': 'PHP info disclosure'},
        {'path': '/server-status', 'description': 'Apache server status'},
        {'path': '/server-info', 'description': 'Apache server info'},
        
        # Check HTTP methods
        {'method': 'OPTIONS', 'path': '/', 'description': 'HTTP methods check'},
        {'method': 'TRACE', 'path': '/', 'description': 'TRACE method enabled'},
    ]
    
    parsed_url = urlparse(target.url)
    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
    
    for check in nikto_checks:
        try:
            test_url = base_url + check.get('path', '/')
            method = check.get('method', 'GET')
            
            response = make_request_with_retry(
                stealth_session, 
                test_url, 
                max_retries=target.max_retries,
                timeout=target.request_timeout,
                method=method
            )
            
            if response is None:
                # Request failed after all retries
                failed_checks += 1
                continue
            
            # Check headers if specified
            if 'header' in check:
                header_value = response.headers.get(check['header'])
                if header_value:
                    findings.append({
                        'url': test_url,
                        'issue': check['description'],
                        'evidence': f"{check['header']}: {header_value}",
                        'severity': 'info'
                    })
                    logger.debug(f"Nikto found header: {check['header']} = {header_value}")
            
            # Check for successful responses
            if 200 <= response.status_code < 300:
                findings.append({
                    'url': test_url,
                    'issue': check['description'],
                    'status_code': response.status_code,
                    'severity': 'medium'
                })
                
                HiddenContent.objects.create(
                    session=session,
                    url=test_url,
                    content_type='other',
                    discovery_method='nikto',
                    status_code=response.status_code,
                    risk_level='medium',
                    notes=check['description']
                )
                logger.debug(f"Nikto finding: {test_url} - {check['description']}")
        
        except Exception as e:
            failed_checks += 1
            logger.debug(f"Nikto check failed for {check.get('description', 'unknown')}: {e}")
            continue
    
    tool_result.status = 'completed'
    tool_result.completed_at = timezone.now()
    tool_result.findings_count = len(findings)
    tool_result.parsed_results = findings
    tool_result.raw_output = json.dumps(findings, indent=2)
    tool_result.save()
    
    logger.info(f"Nikto scan complete for session {session.id}: "
               f"{len(findings)} findings, {failed_checks} failed checks")


def run_wikto_scan(session, target, stealth_session):
    """Simulate Wikto-style scanning (Windows-focused Nikto alternative)"""
    logger.info(f"Starting Wikto scan for session {session.id}")
    tool_result = ToolScanResult.objects.create(
        session=session,
        tool_name='wikto',
        status='running'
    )
    
    findings = []
    failed_checks = 0
    consecutive_failures = 0
    EARLY_TERMINATION_LIMIT = 10

    # Wikto-style checks (Windows/IIS focused)
    wikto_checks = [
        '/web.config',
        '/Web.config',
        '/_vti_bin/',
        '/_vti_pvt/',
        '/aspnet_client/',
        '/App_Data/',
        '/bin/',
        '/Trace.axd',
        '/trace.axd',
        '/elmah.axd',
        '/admin',
        '/administrator',
        '/iisadmin/',
        '/scripts/',
        '/certsrv/',
        '/exchange/',
        '/owa/',
        '/ecp/',
    ]
    
    parsed_url = urlparse(target.url)
    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
    
    for path in wikto_checks:
        test_url = base_url + path
        
        try:
            response = make_request_with_retry(
                stealth_session, 
                test_url, 
                max_retries=target.max_retries,
                timeout=target.request_timeout,
                allow_redirects=False
            )
            
            if response is None:
                # Request failed after all retries
                failed_checks += 1
                consecutive_failures += 1
                if consecutive_failures >= EARLY_TERMINATION_LIMIT:
                    logger.info(
                        f"Wikto early termination for session {session.id}: "
                        f"{consecutive_failures} consecutive failures"
                    )
                    break
                continue
            
            if 200 <= response.status_code < 400:
                consecutive_failures = 0
                findings.append({
                    'url': test_url,
                    'status_code': response.status_code,
                    'issue': f'Accessible resource: {path}',
                    'severity': 'medium'
                })
                
                HiddenContent.objects.create(
                    session=session,
                    url=test_url,
                    content_type='config' if 'config' in path.lower() else 'directory',
                    discovery_method='wikto',
                    status_code=response.status_code,
                    risk_level='medium',
                    notes=f'Windows/IIS resource found: {path}'
                )
                logger.debug(f"Wikto found: {test_url} (status: {response.status_code})")
            else:
                consecutive_failures += 1
                if consecutive_failures >= EARLY_TERMINATION_LIMIT:
                    logger.info(
                        f"Wikto early termination for session {session.id}: "
                        f"{consecutive_failures} consecutive non-success responses"
                    )
                    break
        
        except Exception as e:
            failed_checks += 1
            consecutive_failures += 1
            logger.debug(f"Wikto check failed for {path}: {e}")
            if consecutive_failures >= EARLY_TERMINATION_LIMIT:
                logger.info(
                    f"Wikto early termination for session {session.id}: "
                    f"{consecutive_failures} consecutive failures"
                )
                break
            continue
    
    tool_result.status = 'completed'
    tool_result.completed_at = timezone.now()
    tool_result.findings_count = len(findings)
    tool_result.parsed_results = findings
    tool_result.save()
    
    logger.info(f"Wikto scan complete for session {session.id}: "
               f"{len(findings)} findings, {failed_checks} failed checks")


def brute_force_paths(session, target, stealth_session):
    """Brute force common paths and patterns"""
    logger.info(f"Starting brute force for session {session.id}")
    parsed_url = urlparse(target.url)
    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
    
    successful_attempts = 0
    failed_attempts = 0
    
    # Common path patterns to brute force
    patterns = [
        # Numeric IDs
        *[f'/api/users/{i}' for i in range(1, 6)],
        *[f'/api/items/{i}' for i in range(1, 6)],
        *[f'/user/{i}' for i in range(1, 6)],
        
        # Year-based
        *[f'/archive/{year}' for year in range(2020, 2025)],
        *[f'/blog/{year}' for year in range(2020, 2025)],
        
        # Common variations
        '/api/v1', '/api/v2', '/api/v3',
        '/v1', '/v2', '/v3',
        '/old', '/new', '/beta', '/test',
    ]
    
    for path in patterns:
        test_url = base_url + path
        
        try:
            response = make_request_with_retry(
                stealth_session, 
                test_url, 
                max_retries=target.max_retries,
                timeout=target.request_timeout,
                allow_redirects=False
            )
            
            if response is None:
                # Request failed after all retries, still record the attempt
                failed_attempts += 1
                BruteForceAttempt.objects.create(
                    session=session,
                    base_url=base_url,
                    path_tested=path,
                    full_url=test_url,
                    status_code=None,
                    success=False
                )
                continue
            
            success = 200 <= response.status_code < 400
            
            BruteForceAttempt.objects.create(
                session=session,
                base_url=base_url,
                path_tested=path,
                full_url=test_url,
                status_code=response.status_code,
                response_time=response.elapsed.total_seconds(),
                content_length=len(response.content),
                success=success
            )
            
            if success:
                successful_attempts += 1
                DiscoveredURL.objects.get_or_create(
                    session=session,
                    url=test_url,
                    defaults={
                        'discovery_method': 'brute_force',
                        'status_code': response.status_code,
                        'is_hidden': True,
                    }
                )
                logger.debug(f"Brute force success: {test_url} (status: {response.status_code})")
        
        except Exception as e:
            failed_attempts += 1
            logger.debug(f"Brute force error testing {path}: {e}")
            continue
    
    logger.info(f"Brute force complete for session {session.id}: "
               f"{successful_attempts} successful, {failed_attempts} failed")


def infer_content(session, target, stealth_session):
    """Infer potential URLs based on discovered content"""
    logger.info(f"Starting content inference for session {session.id}")
    discovered_urls = session.discovered_urls.all()[:50]  # Limit for performance
    
    inferences_created = 0
    verifications_successful = 0
    
    for discovered in discovered_urls:
        parsed = urlparse(discovered.url)
        path = parsed.path
        
        # Pattern 1: Version inference
        # If we see /api/v1, try v2, v3, etc.
        version_match = re.search(r'/v(\d+)/', path)
        if version_match:
            current_version = int(version_match.group(1))
            for new_version in range(1, current_version + 3):
                if new_version != current_version:
                    new_path = path.replace(f'/v{current_version}/', f'/v{new_version}/')
                    inferred_url = urlunparse((parsed.scheme, parsed.netloc, new_path, '', '', ''))
                    
                    _, created = InferredContent.objects.get_or_create(
                        session=session,
                        inferred_url=inferred_url,
                        defaults={
                            'source_url': discovered.url,
                            'inference_type': 'version',
                            'confidence': 0.8,
                            'reasoning': f'Version pattern detected, inferred v{new_version} from v{current_version}'
                        }
                    )
                    if created:
                        inferences_created += 1
        
        # Pattern 2: File extension variation
        # If we see file.html, try file.php, file.asp, etc.
        if '.' in path.split('/')[-1]:
            filename = path.split('/')[-1]
            name, ext = filename.rsplit('.', 1)
            for new_ext in ['php', 'asp', 'aspx', 'jsp', 'html', 'htm']:
                if new_ext != ext:
                    new_filename = f"{name}.{new_ext}"
                    new_path = path.rsplit('/', 1)[0] + '/' + new_filename
                    inferred_url = urlunparse((parsed.scheme, parsed.netloc, new_path, '', '', ''))
                    
                    _, created = InferredContent.objects.get_or_create(
                        session=session,
                        inferred_url=inferred_url,
                        defaults={
                            'source_url': discovered.url,
                            'inference_type': 'pattern',
                            'confidence': 0.6,
                            'reasoning': f'File extension variation: .{ext} -> .{new_ext}'
                        }
                    )
                    if created:
                        inferences_created += 1
        
        # Pattern 3: Backup file inference
        # If we see config.php, try config.php.bak, config.php~, etc.
        if path.endswith(('.php', '.asp', '.aspx', '.conf', '.config')):
            for suffix in ['.bak', '.backup', '.old', '~', '.save']:
                inferred_url = discovered.url + suffix
                
                _, created = InferredContent.objects.get_or_create(
                    session=session,
                    inferred_url=inferred_url,
                    defaults={
                        'source_url': discovered.url,
                        'inference_type': 'pattern',
                        'confidence': 0.7,
                        'reasoning': f'Backup file pattern: added {suffix} suffix'
                    }
                )
                if created:
                    inferences_created += 1
        
        # Pattern 4: Technology stack inference
        # If we see WordPress files, infer other WP paths
        if 'wp-content' in path or 'wp-includes' in path:
            wp_paths = ['/wp-admin/', '/wp-login.php', '/xmlrpc.php', '/wp-config.php.bak']
            base_url = urlunparse((parsed.scheme, parsed.netloc, '', '', '', ''))
            
            for wp_path in wp_paths:
                inferred_url = base_url + wp_path
                
                _, created = InferredContent.objects.get_or_create(
                    session=session,
                    inferred_url=inferred_url,
                    defaults={
                        'source_url': discovered.url,
                        'inference_type': 'technology',
                        'confidence': 0.9,
                        'reasoning': 'WordPress detected, inferring standard WP paths'
                    }
                )
                if created:
                    inferences_created += 1
    
    logger.info(f"Created {inferences_created} inferences for session {session.id}")
    
    # Verify top inferred content (high confidence only)
    # Note: Inferences remain as verified=False if verification fails, allowing retry later
    high_confidence = session.inferred_content.filter(confidence__gte=0.7, verified=False)[:20]
    
    for inferred in high_confidence:
        try:
            response = make_request_with_retry(
                stealth_session,
                inferred.inferred_url,
                max_retries=target.max_retries,
                timeout=target.request_timeout,
                method='GET'
            )
            
            if response is None:
                # Request failed completely - leave unverified for potential retry
                logger.debug(f"Could not verify inference (request failed): {inferred.inferred_url}")
                continue
            
            inferred.verified = True
            inferred.verified_at = timezone.now()
            inferred.exists = 200 <= response.status_code < 400
            inferred.status_code = response.status_code
            inferred.save()
            
            if inferred.exists:
                verifications_successful += 1
                DiscoveredURL.objects.get_or_create(
                    session=session,
                    url=inferred.inferred_url,
                    defaults={
                        'discovery_method': 'inference',
                        'status_code': response.status_code,
                        'is_hidden': True,
                    }
                )
                logger.debug(f"Verified inference: {inferred.inferred_url} (status: {response.status_code})")
        
        except (Timeout, ConnectionError, SSLError, RequestException) as e:
            # Expected network errors - leave unverified for potential retry
            logger.debug(f"Network error verifying inference {inferred.inferred_url}: {e}")
            continue
        except Exception as e:
            # Unexpected error - log at warning level for investigation
            logger.warning(f"Unexpected error verifying inference {inferred.inferred_url}: {e}", exc_info=True)
            continue
    
    logger.info(f"Inference complete for session {session.id}: "
               f"{inferences_created} created, {verifications_successful} verified")


@api_view(['GET'])
def spider_results(request, session_id):
    """Get results of a spider session"""
    try:
        session = SpiderSession.objects.get(id=session_id)
        
        data = {
            'session_id': session.id,
            'status': session.status,
            'current_phase': session.current_phase,
            'target': {
                'id': session.target.id,
                'name': session.target.name,
                'url': session.target.url,
            },
            'statistics': {
                'urls_discovered': session.urls_discovered,
                'urls_crawled': session.urls_crawled,
                'hidden_content_found': session.hidden_content_found,
                'inference_results': session.inference_results,
                'parameters_discovered': session.parameters_discovered,
            },
            'error_message': getattr(session, 'error_message', '') or '',
            'discovered_urls_total': session.discovered_urls.count(),
            'started_at': session.started_at.isoformat(),
            'completed_at': session.completed_at.isoformat() if session.completed_at else None,
            
            'discovered_urls': [{
                'url': url.url,
                'method': url.discovery_method,
                'status_code': url.status_code,
                'is_hidden': url.is_hidden,
                'is_interesting': url.is_interesting,
            } for url in session.discovered_urls.all()[:1000]],
            
            'hidden_content': [{
                'url': content.url,
                'type': content.content_type,
                'method': content.discovery_method,
                'risk_level': content.risk_level,
                'status_code': content.status_code,
            } for content in session.hidden_content.all()],
            
            'tool_results': [{
                'tool': result.tool_name,
                'status': result.status,
                'findings_count': result.findings_count,
                'completed_at': result.completed_at.isoformat() if result.completed_at else None,
            } for result in session.tool_results.all()],
            
            'inferred_content': [{
                'url': inf.inferred_url,
                'type': inf.inference_type,
                'confidence': inf.confidence,
                'verified': inf.verified,
                'exists': inf.exists,
            } for inf in session.inferred_content.filter(verified=True, exists=True)],
            
            'discovered_parameters': [{
                'parameter_name': param.parameter_name,
                'parameter_value': param.parameter_value,
                'parameter_type': param.parameter_type,
                'target_url': param.target_url,
                'risk_level': param.risk_level,
                'http_method': param.http_method,
                'reveals_debug_info': param.reveals_debug_info,
                'reveals_source_code': param.reveals_source_code,
                'reveals_hidden_content': param.reveals_hidden_content,
            } for param in session.discovered_parameters.all()],
        }
        
        return Response(data)
    except SpiderSession.DoesNotExist:
        return Response({'error': 'Session not found'}, status=404)


def discover_hidden_parameters(session, target, stealth_session, verify_ssl):
    """Discover hidden parameters using common debug parameter names and values.

    Uses a two-phase approach to reduce the number of total requests:

    Phase 1 (probe): test each parameter name with only two sentinel values
    ('true' and '1') via GET.  Collect the names that produce any response
    difference from the baseline.

    Phase 2 (full): for the parameters that showed a difference, run the full
    set of values (GET + POST).  Parameters that were silent in Phase 1 are
    skipped entirely.

    The total number of discovery attempts is capped at
    ``target.max_parameter_tests`` to prevent combinatorial explosion.
    """

    # Common debug parameter names
    parameter_names = [
        'debug', 'test', 'hide', 'source', 'dev', 'developer',
        'admin', 'trace', 'verbose', 'log', 'logging', 'show',
        'display', 'output', 'print', 'dump', 'echo', 'preview',
        'view', 'mode', 'env', 'environment', 'config', 'configuration',
        'demo', 'example', 'sample', 'internal', 'backdoor',
        'old', 'legacy', 'deprecate', 'obsolete', 'temp', 'tmp',
    ]

    # Full set of parameter values (used only in Phase 2)
    parameter_values = [
        'true', 'false', 'yes', 'no', 'on', 'off',
        '1', '0', 'enabled', 'disabled', 'enable', 'disable',
        'all', 'full', 'complete', 'verbose', 'detailed',
    ]

    # Sentinel values used in the fast Phase 1 probe
    PROBE_VALUES = ['true', '1']

    # Cap on total attempts across all URLs (prevents combinatorial explosion)
    max_tests = getattr(target, 'max_parameter_tests', 100)

    # ── Build list of URLs to test ───────────────────────────────────────────
    urls_to_test = [target.url]

    interesting_urls = session.discovered_urls.filter(is_interesting=True)[:10]
    for discovered in interesting_urls:
        if discovered.url not in urls_to_test:
            urls_to_test.append(discovered.url)

    if len(urls_to_test) == 1:
        regular_urls = session.discovered_urls.all()[:5]
        for discovered in regular_urls:
            if discovered.url not in urls_to_test:
                urls_to_test.append(discovered.url)

    tests_used = 0  # running count of attempts made

    # ── Per-URL testing ──────────────────────────────────────────────────────
    for test_url in urls_to_test:
        if tests_used >= max_tests:
            logger.info(
                f"Parameter discovery: reached max_parameter_tests={max_tests} "
                f"after {tests_used} attempts (session {session.id})"
            )
            break

        baseline_response = get_baseline_response(test_url, stealth_session, verify_ssl)
        if not baseline_response:
            continue

        # ── Phase 1: fast probe ──────────────────────────────────────────────
        responsive_params = []
        for param_name in parameter_names:
            if tests_used >= max_tests:
                break
            for probe_value in PROBE_VALUES:
                if tests_used >= max_tests:
                    break
                test_parameter_get(
                    session, test_url, param_name, probe_value,
                    baseline_response, stealth_session, verify_ssl
                )
                tests_used += 1

            # Mark this param as interesting if any attempt produced a diff
            if session.parameter_attempts.filter(
                target_url=test_url,
                parameter_name=param_name,
                response_diff=True,
            ).exists():
                responsive_params.append(param_name)

        logger.debug(
            f"Parameter discovery Phase 1 on {test_url}: "
            f"{len(responsive_params)}/{len(parameter_names)} responsive params"
        )

        # ── Phase 2: full test on responsive params only ─────────────────────
        for param_name in responsive_params:
            for param_value in parameter_values:
                if tests_used >= max_tests:
                    break
                # Skip sentinel values already tested in Phase 1
                if param_value in PROBE_VALUES:
                    continue
                test_parameter_get(
                    session, test_url, param_name, param_value,
                    baseline_response, stealth_session, verify_ssl
                )
                tests_used += 1
                if tests_used >= max_tests:
                    break
                test_parameter_post(
                    session, test_url, param_name, param_value,
                    baseline_response, stealth_session, verify_ssl
                )
                tests_used += 1
            if tests_used >= max_tests:
                break

    logger.info(
        f"Parameter discovery complete for session {session.id}: "
        f"{tests_used} total attempts (cap={max_tests})"
    )

    # Brute force discovered parameters
    brute_force_discovered_parameters(session, stealth_session, verify_ssl)


def get_baseline_response(url, stealth_session, verify_ssl):
    """Get baseline response without any parameters"""
    try:
        response = stealth_session.get(url, timeout=5, verify=verify_ssl)
        return {
            'status_code': response.status_code,
            'content_length': len(response.content),
            'content': response.text,
            'headers': dict(response.headers),
        }
    except Exception as e:
        return None


def test_parameter_get(session, url, param_name, param_value, baseline, stealth_session, verify_ssl):
    """Test parameter with GET request"""
    from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
    
    # Parse URL and add parameter
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    params[param_name] = [param_value]
    
    new_query = urlencode(params, doseq=True)
    test_url = urlunparse((
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, new_query, parsed.fragment
    ))
    
    try:
        response = stealth_session.get(test_url, timeout=5, verify=verify_ssl)
        
        # Analyze response
        response_diff = (
            response.status_code != baseline['status_code'] or
            abs(len(response.content) - baseline['content_length']) > 100
        )
        
        behavior_changed = response_diff
        error_revealed = check_for_errors(response.text)
        content_revealed = check_for_new_content(response.text, baseline['content'])
        
        # Record attempt
        attempt = ParameterDiscoveryAttempt.objects.create(
            session=session,
            target_url=url,
            parameter_name=param_name,
            parameter_value=param_value,
            http_method='GET',
            parameter_location='query',
            status_code=response.status_code,
            response_time=response.elapsed.total_seconds(),
            content_length=len(response.content),
            response_diff=response_diff,
            behavior_changed=behavior_changed,
            error_revealed=error_revealed,
            content_revealed=content_revealed,
        )
        
        # If parameter had an effect, mark it as discovered
        if behavior_changed or error_revealed or content_revealed:
            discover_parameter(
                session, url, param_name, param_value, 'GET',
                response, baseline, error_revealed, content_revealed
            )
    
    except Exception as e:
        pass


def test_parameter_post(session, url, param_name, param_value, baseline, stealth_session, verify_ssl):
    """Test parameter with POST request (both query string and body)"""
    from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
    
    # Parse URL and add parameter to query string
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    params[param_name] = [param_value]
    
    new_query = urlencode(params, doseq=True)
    test_url = urlunparse((
        parsed.scheme, parsed.netloc, parsed.path,
        parsed.params, new_query, parsed.fragment
    ))
    
    # Also add parameter to POST body
    post_data = {param_name: param_value}
    
    try:
        response = stealth_session.post(
            test_url,
            data=post_data,
            timeout=5,
            verify=verify_ssl
        )
        
        # Analyze response
        response_diff = (
            response.status_code != baseline['status_code'] or
            abs(len(response.content) - baseline['content_length']) > 100
        )
        
        behavior_changed = response_diff
        error_revealed = check_for_errors(response.text)
        content_revealed = check_for_new_content(response.text, baseline['content'])
        
        # Record attempt
        attempt = ParameterDiscoveryAttempt.objects.create(
            session=session,
            target_url=url,
            parameter_name=param_name,
            parameter_value=param_value,
            http_method='POST',
            parameter_location='both',
            status_code=response.status_code,
            response_time=response.elapsed.total_seconds(),
            content_length=len(response.content),
            response_diff=response_diff,
            behavior_changed=behavior_changed,
            error_revealed=error_revealed,
            content_revealed=content_revealed,
        )
        
        # If parameter had an effect, mark it as discovered
        if behavior_changed or error_revealed or content_revealed:
            discover_parameter(
                session, url, param_name, param_value, 'POST',
                response, baseline, error_revealed, content_revealed
            )
    
    except Exception as e:
        pass


def check_for_errors(content):
    """Check if response contains error or debug information"""
    error_patterns = [
        'error', 'exception', 'traceback', 'stack trace',
        'warning', 'debug', 'sql', 'query', 'database',
        'path', 'file not found', 'undefined', 'null',
    ]
    
    content_lower = content.lower()
    for pattern in error_patterns:
        if pattern in content_lower:
            return True
    return False


def check_for_new_content(response_content, baseline_content):
    """Check if response reveals new content compared to baseline"""
    # Simple length comparison
    if abs(len(response_content) - len(baseline_content)) > 500:
        return True
    
    # Check for new sections or elements
    new_keywords = [
        'hidden', 'secret', 'internal', 'admin', 'developer',
        'config', 'configuration', 'debug', 'trace', 'log',
    ]
    
    response_lower = response_content.lower()
    baseline_lower = baseline_content.lower()
    
    for keyword in new_keywords:
        if keyword in response_lower and keyword not in baseline_lower:
            return True
    
    return False


def discover_parameter(session, url, param_name, param_value, method, response, baseline, error_revealed, content_revealed):
    """Mark a parameter as discovered"""
    
    # Determine parameter type
    param_type = 'other'
    if 'debug' in param_name.lower() or 'trace' in param_name.lower():
        param_type = 'debug'
    elif 'test' in param_name.lower() or 'demo' in param_name.lower():
        param_type = 'test'
    elif 'admin' in param_name.lower():
        param_type = 'admin'
    elif 'dev' in param_name.lower() or 'developer' in param_name.lower():
        param_type = 'developer'
    elif any(x in param_name.lower() for x in ['show', 'hide', 'display', 'view']):
        param_type = 'feature_flag'
    
    # Determine risk level
    risk_level = 'low'
    if error_revealed:
        risk_level = 'high'
    elif content_revealed:
        risk_level = 'medium'
    elif response.status_code != baseline['status_code']:
        risk_level = 'medium'
    
    # Build evidence
    evidence_parts = []
    if response.status_code != baseline['status_code']:
        evidence_parts.append(f"Status code changed from {baseline['status_code']} to {response.status_code}")
    if abs(len(response.content) - baseline['content_length']) > 100:
        evidence_parts.append(f"Content length changed from {baseline['content_length']} to {len(response.content)}")
    if error_revealed:
        evidence_parts.append("Response reveals error/debug information")
    if content_revealed:
        evidence_parts.append("Response reveals new content")
    
    evidence = "; ".join(evidence_parts)
    
    # Check for source code revelation
    reveals_source = any(x in response.text.lower() for x in ['<?php', '<?=', '<%', 'def ', 'function ', 'class '])
    
    # Create discovered parameter
    try:
        param, created = DiscoveredParameter.objects.get_or_create(
            session=session,
            target_url=url,
            parameter_name=param_name,
            parameter_value=param_value,
            defaults={
                'parameter_type': param_type,
                'http_method': method,
                'discovery_evidence': evidence,
                'risk_level': risk_level,
                'reveals_debug_info': error_revealed,
                'reveals_source_code': reveals_source,
                'reveals_hidden_content': content_revealed,
                'enables_functionality': response.status_code == 200 and baseline['status_code'] != 200,
                'causes_error': response.status_code >= 500,
            }
        )
    except Exception as e:
        pass


def brute_force_discovered_parameters(session, stealth_session, verify_ssl):
    """Perform brute force on discovered parameters to find more values"""
    
    discovered_params = session.discovered_parameters.all()[:10]  # Limit for performance
    
    # Brute force values
    brute_values = [
        # Boolean variations
        'True', 'False', 'TRUE', 'FALSE', 'Yes', 'No', 'YES', 'NO',
        # Numbers
        '2', '3', '10', '100', '1000', '-1',
        # Special values
        'null', 'none', 'undefined', '*', 'all', 'everything',
        # Common strings
        'admin', 'root', 'system', 'test', 'dev', 'prod',
        # Path traversal
        '../', '../../', '../../../',
        # SQL injection attempts (detection only)
        "' OR '1'='1", "1' OR '1'='1",
    ]
    
    for param in discovered_params:
        baseline_url = param.target_url
        
        for test_value in brute_values:
            if test_value == param.parameter_value:
                continue  # Skip the original value
            
            try:
                # Build test URL
                from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
                parsed = urlparse(baseline_url)
                params_dict = parse_qs(parsed.query)
                params_dict[param.parameter_name] = [test_value]
                
                new_query = urlencode(params_dict, doseq=True)
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, new_query, parsed.fragment
                ))
                
                # Make request
                if param.http_method == 'GET':
                    response = stealth_session.get(test_url, timeout=3, verify=verify_ssl)
                else:
                    response = stealth_session.post(
                        test_url,
                        data={param.parameter_name: test_value},
                        timeout=3,
                        verify=verify_ssl
                    )
                
                # Check for interesting response
                success = False
                finding = ""
                
                if response.status_code == 200:
                    success = True
                    finding = f"Valid response with value '{test_value}'"
                elif response.status_code >= 500:
                    success = True
                    finding = f"Server error triggered with value '{test_value}'"
                elif check_for_errors(response.text):
                    success = True
                    finding = f"Error information revealed with value '{test_value}'"
                
                # Record brute force attempt
                ParameterBruteForce.objects.create(
                    session=session,
                    discovered_parameter=param,
                    test_value=test_value,
                    test_description=f"Testing alternate value for {param.parameter_name}",
                    status_code=response.status_code,
                    response_time=response.elapsed.total_seconds(),
                    content_length=len(response.content),
                    success=success,
                    finding_description=finding if success else None,
                )
                
                # Small delay
                time.sleep(0.05)
                
            except Exception as e:
                continue


@api_view(['GET'])
def session_analytics(request):
    """
    API endpoint to get comprehensive spider session analytics
    Returns global statistics and recent session details
    """
    from django.db.models import Sum, Count, Q
    
    try:
        # Get all sessions
        all_sessions = SpiderSession.objects.all()
        
        # Calculate global statistics
        total_sessions = all_sessions.count()
        completed_sessions = all_sessions.filter(status='completed').count()
        failed_sessions = all_sessions.filter(status='failed').count()
        running_sessions = all_sessions.filter(status='running').count()
        
        # Aggregate totals using Sum for better performance
        aggregates = all_sessions.aggregate(
            total_urls=Sum('urls_discovered'),
            total_hidden_content=Sum('hidden_content_found'),
            total_parameters=Sum('parameters_discovered')
        )
        total_urls = aggregates['total_urls'] or 0
        total_hidden_content = aggregates['total_hidden_content'] or 0
        total_parameters = aggregates['total_parameters'] or 0
        
        # Get recent 50 sessions ordered by most recent first
        recent_sessions = all_sessions.select_related('target').order_by('-started_at')[:50]
        
        sessions_data = []
        for session in recent_sessions:
            # Get brute force stats using aggregation
            brute_force_stats = BruteForceAttempt.objects.filter(session=session).aggregate(
                total=Count('id'),
                successful=Count('id', filter=Q(success=True)),
                failed=Count('id', filter=Q(success=False))
            )
            
            # Get inference stats using aggregation
            inference_stats = InferredContent.objects.filter(session=session).aggregate(
                created=Count('id'),
                verified=Count('id', filter=Q(verified=True))
            )
            
            # Get parameter discovery stats using aggregation
            param_discovery_attempts = ParameterDiscoveryAttempt.objects.filter(session=session).count()
            params_discovered = DiscoveredParameter.objects.filter(session=session).count()
            
            session_data = {
                'id': session.id,
                'target_url': session.target.url,
                'status': session.status,
                'started_at': session.started_at.isoformat() if session.started_at else None,
                'completed_at': session.completed_at.isoformat() if session.completed_at else None,
                'urls_discovered': session.urls_discovered,
                'hidden_content_found': session.hidden_content_found,
                'brute_force': {
                    'successful': brute_force_stats['successful'] or 0,
                    'failed': brute_force_stats['failed'] or 0,
                    'total': brute_force_stats['total'] or 0,
                },
                'inference': {
                    'created': inference_stats['created'] or 0,
                    'verified': inference_stats['verified'] or 0,
                },
                'parameter_discovery': {
                    'attempts': param_discovery_attempts,
                    'discovered': params_discovered,
                },
            }
            sessions_data.append(session_data)
        
        # Build response
        analytics_data = {
            'global_stats': {
                'total_sessions': total_sessions,
                'completed_sessions': completed_sessions,
                'failed_sessions': failed_sessions,
                'running_sessions': running_sessions,
                'total_urls_discovered': total_urls,
                'total_hidden_content': total_hidden_content,
                'total_parameters_discovered': total_parameters,
            },
            'recent_sessions': sessions_data,
        }
        
        return Response(analytics_data)
        
    except Exception as e:
        logger.error(f"Error fetching analytics: {str(e)}")
        return Response(
            {'error': f'Failed to fetch analytics: {str(e)}'},
            status=500
        )
