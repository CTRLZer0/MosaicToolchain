from android_framework_demands import build_report

def test_build_report_tracks_generated_and_pending_members():
    deps={'images':[{'format':'DEX','imports':[{'name':'Landroid/view/View;->getAlpha()F','provider':''},{'name':'Landroid/view/View;->setAlpha(F)V','provider':''},{'name':'Landroid/view/View;->setFoo(I)V','provider':''},{'name':'Landroid/view/View;->getFoo()I','provider':''},{'name':'Lapp/Internal;->x()V','provider':'classes2.dex'}]}]}
    spec={'methods':[{'class':'Landroid/view/View;','name':'getAlpha','prototype':'()F'}],'staticFields':[]}
    r=build_report(deps,spec,('Landroid/',))
    assert r['summary']['methods']==4 and r['summary']['generatedMethods']==1 and r['summary']['pendingMethods']==3
    candidates={x['symbol'] for x in r['recipeCandidates']}
    assert 'Landroid/view/View;->getFoo()I' in candidates and 'Landroid/view/View;->setFoo(I)V' in candidates

def test_provider_and_prefix_filtering():
    deps={'images':[{'format':'DEX','imports':[{'name':'Ljava/lang/System;->nanoTime()J','provider':''},{'name':'Lfoo/Bar;->x()V','provider':''},{'name':'Landroid/view/View;->x()V','provider':'classes2.dex'}]}]}
    r=build_report(deps,{'methods':[],'staticFields':[]},('Ljava/',))
    assert r['pendingMethods']==['Ljava/lang/System;->nanoTime()J']
