"""Local Streamlit dashboard for cisco_cve_checker.py output."""
from pathlib import Path
import pandas as pd
import streamlit as st

st.set_page_config(page_title='Cisco CVE Dashboard', page_icon='🛡️', layout='wide')
ROOT = Path(__file__).resolve().parent
FIELDS = ['id','hostname','model','firmware','product_family','mapping_status','advisory_id','cve','title','severity','cvss_score','published','last_updated','fixed_version','vulnerability_status','scan_status','match_reason','query_errors','advisory_url','csaf_url']
EXTRA = ['reason_code','affected_range','affected_version_min','affected_version_max',
         'affected_version_max_inclusive','fix_available','remediation','workaround',
         'evidence_source','evidence_detail','confidence','remediation_source']
ASSESSMENT = ['remediation_type','software_status','hardware_status','configuration_status',
              'configuration_requirements','software_evidence','hardware_evidence',
              'fixed_version_scope','planned_fixed_version']
STATE_FIELDS = ['remediation_type','software_status','hardware_status','configuration_status','fixed_version_scope']
FIELDS += EXTRA + ASSESSMENT + ['fix_url','fix_reference_url']
REQUIRED = {'id','hostname','model','firmware','cve','vulnerability_status','scan_status'}
STATUS = ['VULNERABLE','POTENTIALLY_VULNERABLE','NOT_AFFECTED','NO_MATCHES_FOUND','UNKNOWN','SCAN_ERROR']
SEVERITY = ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN']

def normalize(df):
    missing = REQUIRED - set(df.columns)
    if missing:
        raise ValueError('Colunas em falta: ' + ', '.join(sorted(missing)))
    df = df.copy()
    for col in FIELDS:
        if col not in df: df[col] = ''
        df[col] = df[col].fillna('').astype(str).str.strip()
    for col in ['severity','vulnerability_status','scan_status','confidence','fix_available'] + STATE_FIELDS:
        df[col] = df[col].str.upper().replace('', 'UNKNOWN')
    # Generic official portal, not a verified direct firmware download.
    df['fix_url'] = ''
    df.loc[df['fixed_version'].ne('') & df['fix_available'].eq('YES'), 'fix_url'] = 'https://software.cisco.com/download/home'
    df['fix_reference_url'] = df['advisory_url']
    df['severity'] = df['severity'].replace({'INFORMATIONAL':'UNKNOWN','MODERATE':'MEDIUM'})
    df['cvss_score'] = pd.to_numeric(df['cvss_score'], errors='coerce')
    df['device'] = df['hostname'] + ' [' + df['id'] + ']'
    df['valid_cve'] = df['cve'].str.fullmatch(r'CVE-\d{4}-\d{4,}', case=False, na=False)
    df['cve'] = df['cve'].str.upper()
    return df

def pairs(df):
    return df[df['valid_cve']].drop_duplicates(['device','cve'])

def combine(values):
    return ', '.join(sorted({str(v) for v in values if pd.notna(v) and str(v).strip()}))


def unique_link(values):
    links = {str(v) for v in values if pd.notna(v) and str(v).strip()}
    return next(iter(links)) if len(links) == 1 else ''

def advisory_groups(frame):
    frame = frame.copy()
    frame['_advisory_key'] = frame['advisory_id'].where(frame['advisory_id'].ne(''), frame['advisory_url'])
    missing = frame['_advisory_key'].eq('')
    frame.loc[missing, '_advisory_key'] = 'Unidentified: ' + frame.loc[missing, 'title'] + ' | ' + frame.loc[missing, 'cve'] + ' | ' + frame.loc[missing, 'vulnerability_status']
    return frame.groupby(['device', '_advisory_key'], sort=False, dropna=False)


def cve_view(frame):
    valid = frame[frame['valid_cve']]
    grouped = valid.groupby(['device','cve'], sort=False).agg(
        model=('model','first'), firmware=('firmware','first'),
        advisory_id=('advisory_id',combine), title=('title',combine),
        severity=('severity',combine), cvss_score=('cvss_score','max'),
        vulnerability_status=('vulnerability_status',combine),
        fixed_version=('fixed_version',combine), fix_available=('fix_available',combine),
        confidence=('confidence',combine), affected_range=('affected_range',combine), scan_status=('scan_status',combine),
        advisory_url=('advisory_url',lambda x: next((v for v in x if v), '')),
        fix_url=('fix_url',unique_link), fix_reference_url=('fix_reference_url',unique_link),
        **{c:(c,combine) for c in ASSESSMENT}
    ).reset_index()
    cols = list(grouped.columns)
    return pd.concat([grouped, frame.loc[~frame.valid_cve, cols].drop_duplicates()], ignore_index=True)


def render_results(frame, key, show_device=True):
    mode = st.radio('Modo de visualização', ['By Advisory','By CVE','By Device'], horizontal=True, key=key)
    link = {'advisory_url': st.column_config.LinkColumn('Advisory oficial', display_text='Abrir'),
            'fix_url': st.column_config.LinkColumn('Portal de firmware Cisco', display_text='Download'),
            'fix_reference_url': st.column_config.LinkColumn('Referência oficial', display_text='Advisory')}
    if mode == 'By Advisory':
        groups = advisory_groups(frame)
        rows = []
        for (device, aid), part in groups:
            rows.append(dict(device=device, advisory_id=combine(part.advisory_id), title=combine(part.title),
                cve_count=part.loc[part.valid_cve,'cve'].nunique(), cves=combine(part.loc[part.valid_cve,'cve']),
                severity=combine(part.severity), cvss_score=part.cvss_score.max(),
                vulnerability_status=combine(part.vulnerability_status), fixed_version=combine(part.fixed_version),
                fix_available=combine(part.fix_available), confidence=combine(part.confidence),
                advisory_url=next((v for v in part.advisory_url if v), ''), _key=aid,
                **{c:combine(part[c]) for c in ASSESSMENT}))
        table = pd.DataFrame(rows).sort_values('cvss_score', ascending=False, na_position='last')
        st.caption(f'{len(table)} grupos de advisories; CVEs distintos por grupo. Estados e severidades divergentes são preservados.')
        columns = ['device','advisory_id','title','cve_count','severity','cvss_score','vulnerability_status','fixed_version','fix_available','confidence','software_status','hardware_status','configuration_status','fixed_version_scope','planned_fixed_version','remediation_type','advisory_url']
        if not show_device: columns.remove('device')
        st.dataframe(table[columns], hide_index=True, use_container_width=True, column_config={**link, 'cve_count':'N.º de CVEs'})
        options = list(zip(table.device, table._key))
        chosen = st.selectbox('Selecionar advisory para expandir', options, format_func=lambda x: f'{x[0]} — {x[1]}', key=key+'_advisory')
        part = groups.get_group(chosen)
        with st.expander(f'{combine(part.title) or chosen[1]} — {part.loc[part.valid_cve,"cve"].nunique()} CVEs', expanded=True):
            st.dataframe(part[['cve','severity','cvss_score','vulnerability_status','fixed_version','scan_status','match_reason','confidence','fix_available','affected_range','advisory_url','csaf_url'] + ASSESSMENT].drop_duplicates(), hide_index=True, use_container_width=True, column_config=link)
        render_evidence(part, key+'_evidence')
    elif mode == 'By CVE':
        table = cve_view(frame).sort_values('cvss_score', ascending=False, na_position='last')
        columns = ['device','cve','advisory_id','title','severity','cvss_score','vulnerability_status','fixed_version','fix_url','fix_reference_url','fix_available','confidence','affected_range','scan_status'] + STATE_FIELDS + ['planned_fixed_version']
        if not show_device: columns.remove('device')
        st.caption('Uma linha por equipamento e CVE. Estados divergentes são apresentados em conjunto. As linhas sem CVE são preservadas.')
        st.dataframe(table[columns], hide_index=True, use_container_width=True, column_config=link)
        st.caption('Download abre o portal geral Cisco, não um ficheiro de firmware validado. Referências múltiplas estão nos detalhes individuais.')
    else:
        rows = []
        for device, part in frame.groupby('device'):
            valid = part[part.valid_cve]
            confirmed = set(valid.loc[valid.vulnerability_status.eq('VULNERABLE'),'cve'])
            potential = set(valid.loc[valid.vulnerability_status.eq('POTENTIALLY_VULNERABLE'),'cve']) - confirmed
            rows.append(dict(device=device, model=combine(part.model), firmware=combine(part.firmware),
                cve_count=valid.cve.nunique(), advisories=part.loc[part.advisory_id.ne(''),'advisory_id'].nunique(),
                confirmed=len(confirmed), potential=len(potential), scan_status=combine(part.scan_status),
                software_affected=valid.loc[valid.software_status.eq('AFFECTED'),'cve'].nunique(),
                configuration_review=valid.loc[valid.configuration_status.eq('REVIEW_REQUIRED'),'cve'].nunique()))
        st.dataframe(pd.DataFrame(rows).sort_values(['confirmed','potential'],ascending=False), hide_index=True, use_container_width=True)



FIX_LABELS = {'YES':'Correção identificada para o produto', 'NO':'Sem correção indicada pelo fabricante',
              'UNKNOWN':'Disponibilidade desconhecida', 'ADVISORY_FIX_AVAILABLE':'Correção anunciada no advisory; aplicabilidade por confirmar',
              'CONFLICTING':'Informação contraditória sobre a correção'}


def render_evidence(frame, key):
    details = frame[FIELDS + ['device']].drop_duplicates().reset_index(drop=True)
    if details.empty:
        return
    idx = st.selectbox('Evidência individual', list(details.index),
        format_func=lambda i: f"{details.loc[i,'device']} — {details.loc[i,'cve'] or 'Sem CVE'} — {details.loc[i,'advisory_id']} — {details.loc[i,'vulnerability_status']}", key=key)
    r = details.loc[idx]
    st.markdown('**'+str(r.title or r.advisory_id)+'**')
    a,b,c = st.columns(3)
    a.metric('Firmware instalado', r.firmware or '—')
    b.metric('Aplicabilidade', r.vulnerability_status)
    c.metric('Confiança do scanner', r.confidence)
    st.markdown('**Aplicabilidade por camada**')
    a,b,c = st.columns(3)
    a.metric('Software', r.software_status)
    b.metric('Hardware', r.hardware_status)
    c.metric('Configuração', r.configuration_status)
    st.write('Condições documentadas:', r.configuration_requirements or 'Não extraídas; não implica ausência de condições.')
    st.write('Evidência de software:', r.software_evidence or 'Não indicada')
    st.write('Evidência de hardware:', r.hardware_evidence or 'Não indicada')
    if r.configuration_status == 'REVIEW_REQUIRED':
        st.warning('Validar a configuração do equipamento antes de concluir exposição efetiva.')
    st.write('Intervalo afetado:',  r.affected_range or 'Não identificado')
    if r.affected_version_min or r.affected_version_max:
        st.write('Limites reportados:', r.affected_version_min or 'Não indicado', ' / ', r.affected_version_max or 'Não indicado', '| Máximo inclusivo:', r.affected_version_max_inclusive or 'Não indicado')
    st.write('Correção:', FIX_LABELS.get(r.fix_available, r.fix_available))
    st.write('Versão corrigida indicada:', r.fixed_version or 'Não indicada')
    st.write('Âmbito da versão corrigida:', r.fixed_version_scope)
    st.write('Correção planeada (não confirmada):', r.planned_fixed_version or 'Não indicada')
    st.write('Tipo de remediação:', r.remediation_type)
    st.write('Fonte da correção:', r.remediation_source or 'Não indicada')
    if r.fix_url:
        st.link_button('Abrir portal de firmware Cisco', r.fix_url)
        st.caption('Portal geral: pesquisar pelo modelo e confirmar a versão compatível e disponibilidade.')
    if r.vulnerability_status == 'NOT_AFFECTED':
        st.info('O scanner classificou este CVE como não aplicável. Isto não garante que o firmware esteja livre de outros CVEs.')
    else:
        st.caption('Uma versão corrigida indicada não constitui, por si só, uma recomendação de atualização compatível. Valida o modelo e as condições no advisory.')
    st.markdown('**Resolução e mitigações**')
    st.write(r.remediation or 'Resolução não extraída.')
    st.write('Workaround:', r.workaround or 'Não extraído (não significa que não exista).')
    st.markdown('**Evidência da classificação**')
    st.write('Código:', r.reason_code or 'Não disponível (resultado antigo ou sem classificação).')
    st.write('Motivo:', r.match_reason or 'Não indicado')
    st.write('Fonte:', r.evidence_source or 'Não indicada')
    st.write(r.evidence_detail or 'Sem evidência textual extraída.')
    st.write('Advisory:', r.advisory_url)
    st.write('CSAF:', r.csaf_url)
    if r.query_errors:
        st.warning(r.query_errors)


def safe_csv(df):
    df = df.copy()
    for col in df.select_dtypes(include=['object','string']).columns:
        df[col] = df[col].map(lambda x: "'"+x if isinstance(x,str) and x.lstrip().startswith(('=','+','-','@')) else x)
    return df.to_csv(index=False).encode('utf-8-sig')

st.title('Cisco · Vulnerability Dashboard V3.2')
st.caption('Análise local do inventário e dos resultados Cisco PSIRT. Não executa novos pedidos à API.')
with st.sidebar:
    st.header('Fonte de dados')
    upload = st.file_uploader('Carregar CSV alternativo', type=['csv'])
    if st.button('Recarregar dados'): st.rerun()
try:
    source = upload if upload is not None else ROOT / 'cve_results.csv'
    original = pd.read_csv(source, dtype=str, keep_default_na=False, encoding='utf-8-sig')
    missing_v32 = set(ASSESSMENT) - set(original.columns)
    raw = normalize(original)
    export_fields = list(dict.fromkeys(FIELDS + list(original.columns)))
except (OSError, ValueError, pd.errors.ParserError) as exc:
    st.error(f'Não foi possível ler os resultados: {exc}')
    st.info('Coloca cve_results.csv junto ao script ou carrega-o na barra lateral.')
    st.stop()
if raw.empty:
    st.warning('O CSV não contém registos.'); st.stop()
if missing_v32:
    st.info('CSV anterior à V3.2 ou incompleto. Campos em falta: ' + ', '.join(sorted(missing_v32)))
with st.sidebar:
    st.header('Filtros')
    filters = {}
    for col,label in [('device','Equipamento'),('model','Modelo'),('firmware','Firmware'),('severity','Severidade'),('vulnerability_status','Aplicabilidade'),('scan_status','Estado da pesquisa'),('confidence','Confiança'),('fix_available','Disponibilidade de correção'),('reason_code','Motivo da classificação'),('software_status','Estado do software'),('hardware_status','Estado do hardware'),('configuration_status','Estado da configuração'),('remediation_type','Tipo de remediação'),('fixed_version_scope','Âmbito da correção')]:
        filters[col] = st.multiselect(label, sorted(raw[col].unique()))
    query = st.text_input('Pesquisar CVE, título ou advisory')
    hide = st.checkbox('Ocultar não afetados e linhas sem CVE', value=False)
df = raw.copy()
for col, values in filters.items():
    if values: df = df[df[col].isin(values)]
if query.strip():
    mask = pd.Series(False,index=df.index)
    for col in ['cve','title','advisory_id','reason_code','fixed_version','affected_range','planned_fixed_version','configuration_requirements','software_evidence','hardware_evidence']:
        mask |= df[col].str.contains(query.strip(),case=False,regex=False)
    df = df[mask]
if hide: df = df[df['valid_cve'] & (df['vulnerability_status'] != 'NOT_AFFECTED')]
confirmed = pairs(df[df['vulnerability_status']=='VULNERABLE'])
potential = pairs(df[df['vulnerability_status']=='POTENTIALLY_VULNERABLE'])
potential = potential.merge(confirmed[['device','cve']],on=['device','cve'],how='left',indicator=True).query("_merge == 'left_only'")
cols = st.columns(5)
for col,label,val in zip(cols,['Equipamentos','CVEs distintos','Pares VULNERABLE','Pares potenciais','Equip. com falhas'],[df.device.nunique(),df.loc[df.valid_cve,'cve'].nunique(),len(confirmed),len(potential),df.loc[df.scan_status.isin(['PARTIAL','SCAN_ERROR']),'device'].nunique()]):
    col.metric(label,val)
st.caption(f'{len(df)} registos filtrados de {len(raw)}. Pares = equipamento + CVE; VULNERABLE tem precedência sobre potenciais nos indicadores; não implica exposição confirmada pela configuração.')
if df.empty:
    st.warning('Nenhum resultado corresponde aos filtros.'); st.stop()
if raw.scan_status.isin(['PARTIAL','SCAN_ERROR']).any():
    st.warning('Existem pesquisas parciais ou com erro no ficheiro original. Consulta a secção Qualidade dos dados.')
if raw.mapping_status.eq('candidate_generic').any():
    st.info('Existem correspondências genéricas de produto que precisam de validação.')
summary,devices,findings,remedies,quality = st.tabs(['Visão geral','Equipamentos','Vulnerabilidades','Correções e mitigações','Qualidade dos dados'])
with summary:
    a,b = st.columns(2)
    with a:
        st.subheader('Severidade dos CVEs candidatos')
        candidates = pd.concat([confirmed,potential.drop(columns='_merge')],ignore_index=True)
        if candidates.empty: st.info('Sem pares confirmados ou potenciais no filtro.')
        else:
            chart = candidates.groupby(['severity','vulnerability_status']).size().unstack(fill_value=0)
            chart = chart.reindex([s for s in SEVERITY if s in chart.index]+[s for s in chart.index if s not in SEVERITY])
            st.bar_chart(chart)
    with b:
        st.subheader('Estados de aplicabilidade')
        st.bar_chart(df.drop_duplicates(['device','cve','vulnerability_status']).groupby('vulnerability_status').size().rename('Registos'))
    st.subheader('Estados de software, hardware e configuração')
    for field in ['software_status','hardware_status','configuration_status']:
        st.write(field)
        st.bar_chart(df[df.valid_cve].drop_duplicates(['device','cve',field]).groupby(field).size())
    st.subheader('Equipamentos com mais CVEs candidatos')
    counts = pd.DataFrame({'Confirmados':confirmed.groupby('device').size(),'Potenciais':potential.groupby('device').size()}).fillna(0).astype(int)
    if not counts.empty: st.bar_chart(counts.sort_values(['Confirmados','Potenciais'],ascending=False))
    else: st.info('Sem CVEs candidatos.')
with devices:
    st.subheader('Resumo por equipamento')
    base = df.groupby('device').agg(modelo=('model','first'),firmware=('firmware','first'),pesquisa=('scan_status',lambda x:', '.join(sorted(set(x)))))
    base['Confirmados'] = confirmed.groupby('device').size()
    base['Potenciais'] = potential.groupby('device').size()
    base[['Confirmados','Potenciais']] = base[['Confirmados','Potenciais']].fillna(0).astype(int)
    base['Software afetado'] = pairs(df[df.software_status.eq('AFFECTED')]).groupby('device').size().reindex(base.index,fill_value=0)
    base['Configuração por validar'] = pairs(df[df.configuration_status.eq('REVIEW_REQUIRED')]).groupby('device').size().reindex(base.index,fill_value=0)
    st.dataframe(base.sort_values(['Confirmados','Potenciais'],ascending=False),use_container_width=True)
    device = st.selectbox('Detalhes do equipamento',sorted(df.device.unique()))
    selected = df[df.device==device]
    render_results(selected, 'device_view', show_device=False)
with findings:
    st.subheader('Resultados detalhados')
    render_results(df, 'findings_view')
    choices = sorted(df.loc[df.valid_cve,'cve'].unique())
    if choices:
        cve = st.selectbox('Consultar evidências de um CVE',choices)
        render_evidence(df[df.cve==cve], 'cve_evidence')
    st.download_button('Exportar resultados filtrados',safe_csv(df[export_fields]),'cve_results_filtered.csv','text/csv')
with remedies:
    st.subheader('Correções e mitigações')
    st.caption('Resultados candidatos por equipamento e advisory. A disponibilidade anunciada no advisory não confirma uma versão corrigida para o modelo instalado.')
    candidates = df[df.vulnerability_status.isin(['VULNERABLE','POTENTIALLY_VULNERABLE'])].copy()
    if candidates.empty:
        st.info('Sem vulnerabilidades confirmadas ou potenciais nos filtros atuais.')
    else:
        rows = []
        groups = advisory_groups(candidates)
        for (device, aid), part in groups:
            rows.append(dict(device=device, advisory_id=combine(part.advisory_id), title=combine(part.title),
                cve_count=part.loc[part.valid_cve,'cve'].nunique(), firmware=combine(part.firmware),
                cvss_score=part.cvss_score.max(), vulnerability_status=combine(part.vulnerability_status),
                fixed_version=combine(part.fixed_version), fix_available=combine(part.fix_available),
                confidence=combine(part.confidence), remediation_source=combine(part.remediation_source), _key=aid,
                **{c:combine(part[c]) for c in ASSESSMENT}))
        rem = pd.DataFrame(rows).sort_values('cvss_score',ascending=False,na_position='last')
        st.dataframe(rem.drop(columns='_key'),hide_index=True,use_container_width=True)
        chosen = st.selectbox('Consultar resolução por advisory', list(zip(rem.device,rem._key)), format_func=lambda x: f'{x[0]} — {x[1]}', key='rem_advisory')
        render_evidence(groups.get_group(chosen), 'rem_evidence')
        st.download_button('Exportar candidatos e correções',safe_csv(candidates[export_fields]),'cve_remediation.csv','text/csv')
with quality:
    st.subheader('Cobertura e erros do ficheiro original (sem filtros)')
    problems = raw[raw.scan_status.isin(['PARTIAL','SCAN_ERROR']) | raw.vulnerability_status.isin(['UNKNOWN','NO_MATCHES_FOUND']) | raw.mapping_status.eq('candidate_generic') | raw.query_errors.ne('')]
    st.dataframe(problems[['device','model','firmware','mapping_status','scan_status','vulnerability_status','query_errors','match_reason']].drop_duplicates(),hide_index=True,use_container_width=True)
    st.subheader('Cobertura dos campos V3.2')
    st.dataframe(pd.DataFrame([{'Campo':c,'Registos preenchidos':int((raw[c].ne('') & raw[c].ne('UNKNOWN')).sum()),'Total':len(raw)} for c in ASSESSMENT]),hide_index=True)
    st.subheader('Motivos e confiança das classificações')
    st.dataframe(df.groupby(['reason_code','confidence','vulnerability_status'],dropna=False).size().rename('Registos').reset_index(),hide_index=True,use_container_width=True)
    if not raw.reason_code.ne('').any():
        st.warning('O CSV não contém motivos estruturados da V2. Executa novamente o checker atualizado para preencher os novos campos.')
    st.caption('NO_MATCHES_FOUND não significa ausência de vulnerabilidades. Os estados são os produzidos pelo scanner; este dashboard não valida firmware nem configurações.')
