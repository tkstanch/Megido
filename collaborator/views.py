from django.shortcuts import render, get_object_or_404
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from django.contrib.auth.decorators import login_required
from django.conf import settings
import hmac, os
from rest_framework.response import Response
from .models import CollaboratorServer, Interaction
from django.utils import timezone
import uuid
import json


@login_required
def collaborator_dashboard(request):
    """Dashboard view for the collaborator"""
    return render(request, 'collaborator/dashboard.html')


@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def collaborator_servers(request):
    """List or create collaborator servers"""
    if request.method == 'GET':
        servers = CollaboratorServer.objects.filter(owner=request.user)[:50]
        data = [{
            'id': server.id,
            'domain': server.domain,
            'ip_address': server.ip_address,
            'description': server.description,
            'is_active': server.is_active,
            'created_at': server.created_at.isoformat(),
            'interaction_count': server.interactions.count()
        } for server in servers]
        return Response(data)
    
    elif request.method == 'POST':
        server = CollaboratorServer.objects.create(
            owner=request.user,
            domain=request.data.get('domain'),
            ip_address=request.data.get('ip_address', None),
            description=request.data.get('description', ''),
            is_active=request.data.get('is_active', True)
        )
        return Response({
            'id': server.id, 
            'message': 'Collaborator server created'
        }, status=201)


@api_view(['GET', 'PUT', 'DELETE'])
@permission_classes([IsAuthenticated])
def collaborator_server_detail(request, server_id):
    """Get, update or delete a specific collaborator server"""
    server = get_object_or_404(CollaboratorServer, id=server_id, owner=request.user)
    
    if request.method == 'GET':
        data = {
            'id': server.id,
            'domain': server.domain,
            'ip_address': server.ip_address,
            'description': server.description,
            'is_active': server.is_active,
            'created_at': server.created_at.isoformat(),
            'interaction_count': server.interactions.count()
        }
        return Response(data)
    
    elif request.method == 'PUT':
        server.domain = request.data.get('domain', server.domain)
        server.ip_address = request.data.get('ip_address', server.ip_address)
        server.description = request.data.get('description', server.description)
        server.is_active = request.data.get('is_active', server.is_active)
        server.save()
        return Response({'message': 'Server updated'})
    
    elif request.method == 'DELETE':
        server.delete()
        return Response({'message': 'Server deleted'}, status=204)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def interactions(request, server_id):
    """List all interactions for a specific collaborator server"""
    server = get_object_or_404(CollaboratorServer, id=server_id, owner=request.user)
    interactions = server.interactions.all()[:100]
    
    data = [{
        'id': interaction.id,
        'interaction_type': interaction.get_interaction_type_display(),
        'interaction_type_code': interaction.interaction_type,
        'source_ip': interaction.source_ip,
        'timestamp': interaction.timestamp.isoformat(),
        'http_method': interaction.http_method,
        'http_path': interaction.http_path,
        'http_headers': interaction.http_headers,
        'http_body': interaction.http_body,
        'dns_query_type': interaction.dns_query_type,
        'dns_query_name': interaction.dns_query_name,
        'raw_data': interaction.raw_data[:500] if interaction.raw_data else ''
    } for interaction in interactions]
    
    return Response(data)


@api_view(['POST'])
def log_interaction(request, server_id):
    """Log a new interaction for a collaborator server"""
    if not _secret_ok(request):
        return Response({"error": "authentication required"}, status=401)
    server = get_object_or_404(CollaboratorServer, id=server_id)
    if not server.is_active:
        return Response({'error': 'Server is not active'}, status=400)
    
    interaction = Interaction.objects.create(
        server=server,
        interaction_type=request.data.get('interaction_type', 'other'),
        source_ip=request.data.get('source_ip'),
        raw_data=request.data.get('raw_data', ''),
        http_method=request.data.get('http_method'),
        http_path=request.data.get('http_path'),
        http_headers=request.data.get('http_headers'),
        http_body=request.data.get('http_body'),
        dns_query_type=request.data.get('dns_query_type'),
        dns_query_name=request.data.get('dns_query_name')
    )
    
    return Response({
        'id': interaction.id,
        'message': 'Interaction logged'
    }, status=201)


@api_view(['DELETE'])
@permission_classes([IsAuthenticated])
def clear_interactions(request, server_id):
    """Clear all interactions for a specific server"""
    server = get_object_or_404(CollaboratorServer, id=server_id, owner=request.user)
    count = server.interactions.count()
    server.interactions.all().delete()
    return Response({
        'message': f'Cleared {count} interactions'
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def poll_interactions(request, server_id):
    """Poll for new interactions (for real-time updates)"""
    server = get_object_or_404(CollaboratorServer, id=server_id, owner=request.user)
    
    # Get timestamp from query params for polling
    since = request.query_params.get('since')
    
    if since:
        try:
            since_time = timezone.datetime.fromisoformat(since.replace('Z', '+00:00'))
            interactions = server.interactions.filter(timestamp__gt=since_time)[:50]
        except (ValueError, AttributeError):
            interactions = server.interactions.all()[:50]
    else:
        interactions = server.interactions.all()[:50]
    
    data = [{
        'id': interaction.id,
        'interaction_type': interaction.get_interaction_type_display(),
        'interaction_type_code': interaction.interaction_type,
        'source_ip': interaction.source_ip,
        'timestamp': interaction.timestamp.isoformat(),
        'http_method': interaction.http_method,
        'http_path': interaction.http_path,
        'dns_query_type': interaction.dns_query_type,
        'dns_query_name': interaction.dns_query_name,
    } for interaction in interactions]
    
    return Response(data)



def _secret_ok(request):
    expected = os.environ.get('COLLABORATOR_SECRET', '')
    given = request.headers.get('X-Collaborator-Key', '')
    return bool(expected) and hmac.compare_digest(given, expected)

def _gate(request):
    return request.user.is_authenticated or _secret_ok(request)

@api_view(['GET', 'POST'])
def collaborator_create(request):
    """Create a fresh OOB payload - used by Collaborator dashboard (GET) and scanner (POST).
    Returns every key both callers expect."""
    if not _gate(request):
        return Response({'error': 'authentication required'}, status=401)
    sub = uuid.uuid4().hex[:8]
    token = uuid.uuid4().hex  # 32 hex chars, like in your screenshot
    domain = f"{sub}.{token}.oob.127.0.0.1"
    server = CollaboratorServer.objects.create(
        owner=request.user if request.user.is_authenticated else None,
        domain=domain, ip_address='127.0.0.1',
        description=f"OOB payload token={token} scan={request.data.get('scan_id','') if hasattr(request,'data') else ''}",
        is_active=True,
    )
    poll_url = f"/collaborator/api/poll/{server.id}/{token}/"
    http_url = f"http://{domain}"
    return Response({
        'server_id': server.id,
        'id': server.id,
        'token': token,
        'domain': domain,
        'dns': domain,
        'http': http_url,
        'http_url': http_url,
        'poll_url': poll_url,
    }, status=201)

@api_view(['GET'])
def poll_by_token(request, server_id=None, token=None):
    """Dashboard calls /api/poll/<server_id>/<token>/, scanner calls /api/poll/<token>/.
    Token is the 32-hex part of the domain, so match server by domain containing it."""
    if not _gate(request):
        return Response({'error': 'authentication required'}, status=401)
    try:
        if server_id is not None:
            server = get_object_or_404(CollaboratorServer, id=server_id)
            if not token or token not in server.domain:
                return Response({'hits': 0, 'interactions': []}, status=404)
        else:
            server = CollaboratorServer.objects.filter(domain__contains=token).first()
            if not server:
                return Response({'hits': 0, 'interactions': []})
        data = [{
            'id': i.id,
            'interaction_type': i.get_interaction_type_display(),
            'interaction_type_code': i.interaction_type,
            'source_ip': str(i.source_ip),
            'timestamp': i.timestamp.isoformat(),
            'http_method': i.http_method,
            'http_path': i.http_path,
            'dns_query_type': i.dns_query_type,
            'dns_query_name': i.dns_query_name,
        } for i in server.interactions.all()[:50]]
        return Response({'hits': len(data), 'interactions': data, 'server_id': server.id})
    except Exception as e:
        return Response({'hits': 0, 'interactions': [], 'error': str(e)})
