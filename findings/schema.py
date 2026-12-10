"""Schema preprocessing hooks."""


def filter_api_paths(endpoints, **kwargs):
    """Keep only the documented API surface in the OpenAPI schema.

    Django template views are intentionally not part of the API contract.
    """
    return [
        endpoint
        for endpoint in endpoints
        if endpoint[0].startswith("/api/")
    ]
