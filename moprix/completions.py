"""Shell completion scripts. Usage: eval "$(moprix completion bash)"."""

BASH = r"""_moprix() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "quick ports headers subdomains tls web crawl all inventory compare completion --version -h --help" -- "$cur") )
        return
    fi
    case "$prev" in
        -o|--output|-w|--wordlist|compare) COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        inventory) COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        completion) COMPREPLY=( $(compgen -W "bash zsh" -- "$cur") ); return ;;
    esac
    COMPREPLY=( $(compgen -W "-p --ports -t --timeout --threads --no-banner --insecure -w --wordlist --port -o --output --json -q --quiet --no-color --include-subdomains --profile --report-mode --crawl-timeout --max-pages --max-depth --max-requests --delay -h --help" -- "$cur") )
}
complete -F _moprix moprix
"""

ZSH = r"""#compdef moprix
_moprix() {
    local -a cmds
    cmds=(
        'quick:Quick reconnaissance'
        'ports:TCP port scan with banner grabbing'
        'headers:HTTP security header audit'
        'subdomains:DNS subdomain discovery'
        'tls:TLS and certificate inspection'
        'web:Cookies, CORS and HTTP method checks'
        'crawl:Bounded same-origin web surface discovery'
        'all:Run standard or deep assessment (subdomains opt-in)'
        'inventory:Export a normalised host and service inventory'
        'compare:Compare two saved JSON assessment reports'
        'completion:Print shell completion script'
    )
    _arguments -C '1:command:->cmd' '*::arg:->args'
    case $state in
        cmd)
            _describe 'command' cmds
            ;;
        args)
            _arguments \
                '--include-subdomains[include DNS subdomain discovery]' \
                '--profile[standard or deep assessment profile]' \
                '--report-mode[executive, technical or full PDF]' \
                '--max-pages[maximum URLs to visit]' \
                '--max-depth[maximum link depth]' \
                '--max-requests[hard HTTP request budget]' \
                '--delay[minimum delay between HTTP requests]' \
                '--json[print JSON to stdout]' \
                '--no-color[disable colors]' \
                '--no-banner[skip banner collection]' \
                '*:target:'
            ;;
    esac
}
_moprix "$@"
"""

SCRIPTS = {"bash": BASH, "zsh": ZSH}
